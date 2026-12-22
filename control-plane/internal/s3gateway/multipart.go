package s3gateway

// Multipart upload (ADR-055 amendment). Parts wait on the tenant's machine,
// sealed like objects, until the client completes the upload; the parts are
// then put as one ordinary object. Nothing about an unfinished upload reaches
// a node, and it survives a restart of the gateway.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantobjects"
)

const (
	uploadsDirectory = ".uploads"
	uploadFile       = "upload.json"

	// The bounds on what unfinished uploads may hold. One upload is also
	// bounded by the object limit.
	maxOpenUploads = 64
	maxStagedBytes = 1 << 30
	maxPartNumber  = 10_000
	// freeReserve is left free on the disk that takes the parts.
	freeReserve = 256 << 20
	// An upload untouched for this long is removed.
	uploadLifetime = 24 * time.Hour
	// maxPartList bounds the body of a CompleteMultipartUpload.
	maxPartList = 4 << 20
)

var (
	errNoSuchUpload = &apiError{http.StatusNotFound, "NoSuchUpload", "no such multipart upload"}
	errInvalidPart  = &apiError{http.StatusBadRequest, "InvalidPart", "a part is not the one that was uploaded"}
	errStagingFull  = &apiError{http.StatusServiceUnavailable, "SlowDown",
		"unfinished uploads hold all they may; complete or abort one"}
	errDiskFull    = &apiError{http.StatusServiceUnavailable, "ServiceUnavailable", "not enough free disk for this part"}
	errMalformed   = &apiError{http.StatusBadRequest, "MalformedXML", "the list of parts is not valid"}
	uploadIDFormat = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type stagedPart struct {
	// File holds the sealed part, in the upload's directory.
	File   string               `json:"file"`
	ETag   string               `json:"etag"`
	Sealed tenantobjects.Sealed `json:"sealed"`
}

type uploadState struct {
	Bucket string `json:"bucket"`
	Key    string `json:"key"`
}

type upload struct {
	id        string
	directory string
	state     uploadState
	// ending serializes what changes the stored parts: commit, completion and
	// abort.
	ending sync.Mutex

	// The fields below are guarded by uploads.mu.
	parts map[int]stagedPart
	// The bytes of the parts being received, plain and on disk.
	receivingPlain, receivingDisk uint64
	gone                          bool
}

type uploads struct {
	directory string
	mu        sync.Mutex
	open      map[string]*upload
	// free is replaced by tests.
	free func(string) (uint64, bool, error)
}

func partFile(number int) string { return fmt.Sprintf("part-%05d.json", number) }

// writeJSON replaces path with value, whole or not at all.
func writeJSON(path string, value any) error {
	blob, err := json.Marshal(value)
	if err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, blob, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func readJSON(path string, value any) error {
	blob, err := os.ReadFile(path) //nolint:gosec // a path inside the uploads directory
	if err != nil {
		return err
	}
	return json.Unmarshal(blob, value)
}

// loadUploads reads the unfinished uploads a previous run left, drops those
// past their lifetime and whatever a killed run had not finished writing.
func loadUploads(directory string, now time.Time) (*uploads, error) {
	all := &uploads{directory: directory, open: map[string]*upload{}, free: freeSpace}
	entries, err := os.ReadDir(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	for _, found := range entries {
		if !found.IsDir() || !uploadIDFormat.MatchString(found.Name()) {
			continue
		}
		u := &upload{id: found.Name(), directory: filepath.Join(directory, found.Name()), parts: map[int]stagedPart{}}
		info, err := found.Info()
		if err != nil {
			return nil, err
		}
		// Without its description an upload cannot be completed.
		if now.Sub(info.ModTime()) > uploadLifetime || readJSON(filepath.Join(u.directory, uploadFile), &u.state) != nil {
			if err := os.RemoveAll(u.directory); err != nil {
				return nil, err
			}
			continue
		}
		keep := map[string]bool{uploadFile: true}
		files, err := os.ReadDir(u.directory)
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			digits, ok := strings.CutPrefix(file.Name(), "part-")
			digits, isJSON := strings.CutSuffix(digits, ".json")
			number, err := strconv.Atoi(digits)
			if !ok || !isJSON || err != nil || partFile(number) != file.Name() {
				continue
			}
			var part stagedPart
			if readJSON(filepath.Join(u.directory, file.Name()), &part) != nil || part.File != filepath.Base(part.File) {
				continue
			}
			if _, err := os.Stat(filepath.Join(u.directory, part.File)); err != nil {
				continue
			}
			u.parts[number] = part
			keep[file.Name()], keep[part.File] = true, true
		}
		for _, file := range files {
			if !keep[file.Name()] {
				if err := os.Remove(filepath.Join(u.directory, file.Name())); err != nil {
					return nil, err
				}
			}
		}
		all.open[u.id] = u
	}
	return all, nil
}

// expire removes the uploads nobody touched within their lifetime.
func (all *uploads) expire(now time.Time) {
	all.mu.Lock()
	var old []*upload
	for _, u := range all.open {
		// A directory's time moves when a part is committed in it.
		if info, err := os.Stat(u.directory); err == nil && now.Sub(info.ModTime()) > uploadLifetime &&
			u.receivingDisk == 0 {
			old = append(old, u)
		}
	}
	all.mu.Unlock()
	for _, u := range old {
		// One being completed is left to its completion.
		if u.ending.TryLock() {
			_ = all.remove(u)
			u.ending.Unlock()
		}
	}
}

// remove forgets an upload and deletes its parts. The caller holds u.ending.
func (all *uploads) remove(u *upload) error {
	all.mu.Lock()
	u.gone = true
	delete(all.open, u.id)
	all.mu.Unlock()
	return os.RemoveAll(u.directory)
}

func (all *uploads) create(state uploadState) (*upload, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	all.mu.Lock()
	defer all.mu.Unlock()
	if len(all.open) >= maxOpenUploads {
		return nil, errStagingFull
	}
	u := &upload{id: hex.EncodeToString(id), state: state, parts: map[int]stagedPart{}}
	u.directory = filepath.Join(all.directory, u.id)
	if err := os.MkdirAll(u.directory, 0o700); err != nil {
		return nil, err
	}
	if err := writeJSON(filepath.Join(u.directory, uploadFile), state); err != nil {
		_ = os.RemoveAll(u.directory)
		return nil, err
	}
	all.open[u.id] = u
	return u, nil
}

// find returns the upload with this id of this bucket and key.
func (all *uploads) find(bucket, key, id string) (*upload, error) {
	all.mu.Lock()
	defer all.mu.Unlock()
	u := all.open[id]
	if u == nil || u.state.Bucket != bucket || u.state.Key != key {
		return nil, errNoSuchUpload
	}
	return u, nil
}

// reserve holds room for part number of size bytes, before any of it is read,
// and returns the function that gives the room back.
func (all *uploads) reserve(u *upload, number int, size uint64) (func(), error) {
	all.mu.Lock()
	defer all.mu.Unlock()
	if u.gone {
		return nil, errNoSuchUpload
	}
	// The part this one replaces does not count against the object.
	plain := u.receivingPlain + size
	for other, part := range u.parts {
		if other != number {
			plain += part.Sealed.Size
		}
	}
	if plain > tenantobjects.MaxObjectSize {
		return nil, errTooLarge
	}
	disk := tenantobjects.SealedSize(size)
	staged, receiving := disk, disk
	for _, other := range all.open {
		staged += other.receivingDisk
		receiving += other.receivingDisk
		for _, part := range other.parts {
			staged += tenantobjects.SealedSize(part.Sealed.Size)
		}
	}
	if staged > maxStagedBytes {
		return nil, errStagingFull
	}
	// Room for what is on its way, and then for the object the completion
	// writes beside the parts.
	free, known, err := all.free(u.directory)
	if err != nil {
		return nil, fmt.Errorf("s3gateway: read the free disk space: %w", err)
	}
	if known && free < receiving+tenantobjects.SealedSize(plain)+freeReserve {
		return nil, errDiskFull
	}
	u.receivingPlain += size
	u.receivingDisk += disk
	return func() {
		all.mu.Lock()
		defer all.mu.Unlock()
		u.receivingPlain -= size
		u.receivingDisk -= disk
	}, nil
}

// commit makes a received part the one of its number.
func (all *uploads) commit(u *upload, number int, part stagedPart) error {
	u.ending.Lock()
	defer u.ending.Unlock()
	all.mu.Lock()
	defer all.mu.Unlock()
	if u.gone {
		return errNoSuchUpload
	}
	if err := writeJSON(filepath.Join(u.directory, partFile(number)), part); err != nil {
		return err
	}
	if old, ok := u.parts[number]; ok {
		_ = os.Remove(filepath.Join(u.directory, old.File))
	}
	u.parts[number] = part
	return nil
}

func (g *Gateway) createUpload(w http.ResponseWriter, r *http.Request, bucket, key string) {
	g.uploads.expire(g.now())
	u, err := g.uploads.create(uploadState{Bucket: bucket, Key: key})
	if err != nil {
		g.fail(w, r, err)
		return
	}
	writeXML(w, http.StatusOK, struct {
		XMLName  xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ InitiateMultipartUploadResult"`
		Bucket   string
		Key      string
		UploadId string //nolint:revive // the S3 element name
	}{Bucket: bucket, Key: key, UploadId: u.id})
}

func (g *Gateway) uploadPart(w http.ResponseWriter, r *http.Request, bucket, key string, query url.Values,
	payload string) {
	u, err := g.uploads.find(bucket, key, query.Get("uploadId"))
	if err != nil {
		g.fail(w, r, err)
		return
	}
	number, err := strconv.Atoi(query.Get("partNumber"))
	if err != nil || number < 1 || number > maxPartNumber {
		(&apiError{http.StatusBadRequest, "InvalidArgument", "partNumber is 1 to 10000"}).write(w, r)
		return
	}
	length, refused := bodyLength(r, payload)
	if refused == nil && length < 0 {
		refused = &apiError{http.StatusLengthRequired, "MissingContentLength", "a part must say its length"}
	}
	if refused == nil && length > tenantobjects.MaxObjectSize {
		refused = errTooLarge
	}
	if refused != nil {
		refused.write(w, r)
		return
	}
	release, err := g.uploads.reserve(u, number, uint64(length))
	if err != nil {
		g.fail(w, r, err)
		return
	}
	defer release()
	body, refused := verify(limitBody(w, r, length), payload, r.Header)
	if refused != nil {
		refused.write(w, r)
		return
	}
	part, err := stagePart(g.config.Root, u.directory, body, uint64(length))
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if err := g.uploads.commit(u, number, part); err != nil {
		_ = os.Remove(filepath.Join(u.directory, part.File))
		g.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", `"`+part.ETag+`"`)
	w.WriteHeader(http.StatusOK)
}

// stagePart seals the size bytes of body into a new file of directory. Its
// ETag is the SHA-256 of the plaintext, which the client gives back at
// completion.
func stagePart(root *tenantsecrets.Root, directory string, body io.Reader, size uint64) (part stagedPart, err error) {
	file, err := os.CreateTemp(directory, "data-*")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return part, errNoSuchUpload
		}
		return part, err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(file.Name())
		}
	}()
	sum := sha256.New()
	sealed, err := tenantobjects.SealLocal(root, file, io.TeeReader(body, sum))
	if err != nil {
		return part, err
	}
	if sealed.Size != size {
		return part, &apiError{http.StatusBadRequest, "IncompleteBody", "the part is not of the length it declares"}
	}
	return stagedPart{File: filepath.Base(file.Name()), ETag: hex.EncodeToString(sum.Sum(nil)), Sealed: sealed}, nil
}

type completedPart struct {
	PartNumber int
	ETag       string
	// The part's checksums, ChecksumCRC32 and the like.
	Other []struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:",any"`
}

// listedPart is a stored part and what the client says it must hash to.
type listedPart struct {
	path   string
	part   stagedPart
	checks []check
}

// partList matches the client's list with the stored parts and returns them
// in order with the size of the object they make.
func partList(u *upload, parts map[int]stagedPart, listed []completedPart) ([]listedPart, uint64, error) {
	if len(listed) == 0 {
		return nil, 0, errMalformed
	}
	var (
		all   []listedPart
		total uint64
		last  int
	)
	for _, want := range listed {
		if want.PartNumber <= last {
			return nil, 0, &apiError{http.StatusBadRequest, "InvalidPartOrder", "the parts are not in ascending order"}
		}
		last = want.PartNumber
		part, ok := parts[want.PartNumber]
		if !ok || strings.Trim(want.ETag, `"`) != part.ETag {
			return nil, 0, errInvalidPart
		}
		next := listedPart{path: filepath.Join(u.directory, part.File), part: part}
		for _, other := range want.Other {
			algorithm, ok := strings.CutPrefix(other.XMLName.Local, "Checksum")
			algorithm = strings.ToLower(algorithm)
			if !ok || algorithm == "type" {
				continue
			}
			create, known := checksums[algorithm]
			if !known {
				return nil, 0, errNotImplemented("this checksum algorithm is not supported: " + algorithm)
			}
			sum := create()
			value, err := base64.StdEncoding.DecodeString(strings.TrimSpace(other.Value))
			if err != nil || len(value) != sum.Size() {
				return nil, 0, errInvalidPart
			}
			next.checks = append(next.checks, check{sum, value})
		}
		total += part.Sealed.Size
		all = append(all, next)
	}
	if total > tenantobjects.MaxObjectSize {
		return nil, 0, errTooLarge
	}
	return all, total, nil
}

// assemble streams the plaintext of the parts, one after the other, and fails
// the stream if one of them is not what was uploaded.
func assemble(root *tenantsecrets.Root, parts []listedPart) *io.PipeReader {
	reader, writer := io.Pipe()
	write := func(next listedPart) error {
		file, err := os.Open(next.path)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		sum := sha256.New()
		sinks := []io.Writer{writer, sum}
		for _, c := range next.checks {
			sinks = append(sinks, c.hash)
		}
		if err := tenantobjects.OpenLocal(root, io.MultiWriter(sinks...), file, next.part.Sealed); err != nil {
			return err
		}
		if hex.EncodeToString(sum.Sum(nil)) != next.part.ETag || !matchAll(next.checks) {
			return errInvalidPart
		}
		return nil
	}
	go func() {
		for _, next := range parts {
			if err := write(next); err != nil {
				writer.CloseWithError(err)
				return
			}
		}
		_ = writer.Close()
	}()
	return reader
}

func matchAll(checks []check) bool {
	for _, c := range checks {
		if string(c.hash.Sum(nil)) != string(c.want) {
			return false
		}
	}
	return true
}

// objectChecksums are the headers that state a checksum of the whole object.
func objectChecksums(header http.Header) http.Header {
	only := http.Header{}
	for name, values := range header {
		if strings.HasPrefix(strings.ToLower(name), "x-amz-checksum-") {
			only[name] = values
		}
	}
	return only
}

func (g *Gateway) completeUpload(w http.ResponseWriter, r *http.Request, bucket, key, id, payload string) {
	u, err := g.uploads.find(bucket, key, id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	body, refused := verify(limitBody(w, r, maxPartList), payload, http.Header{})
	if refused != nil {
		refused.write(w, r)
		return
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	var request struct {
		Parts []completedPart `xml:"Part"`
	}
	if xml.Unmarshal(raw, &request) != nil {
		errMalformed.write(w, r)
		return
	}
	u.ending.Lock()
	defer u.ending.Unlock()
	g.uploads.mu.Lock()
	gone := u.gone
	stored := make(map[int]stagedPart, len(u.parts))
	for number, part := range u.parts {
		stored[number] = part
	}
	g.uploads.mu.Unlock()
	if gone {
		g.fail(w, r, errNoSuchUpload)
		return
	}
	parts, total, err := partList(u, stored, request.Parts)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if size := r.Header.Get("X-Amz-Mp-Object-Size"); size != "" && size != strconv.FormatUint(total, 10) {
		errInvalidRequest("the parts do not add up to x-amz-mp-object-size").write(w, r)
		return
	}
	assembled := assemble(g.config.Root, parts)
	defer func() { _ = assembled.Close() }()
	source, refused := verify(assembled, "UNSIGNED-PAYLOAD", objectChecksums(r.Header))
	if refused != nil {
		refused.write(w, r)
		return
	}
	store, err := g.open(bucket)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	g.answerSlowly(w, r, func() (any, error) {
		defer g.lock(bucket)()
		result, err := store.Put(r.Context(), key, source, g.config.Nodes, true)
		g.warn(result.Failures)
		g.warn(result.Stale)
		if err != nil {
			return nil, err
		}
		object, err := store.Stat(key)
		if err != nil {
			return nil, err
		}
		if err := g.uploads.remove(u); err != nil {
			g.config.Log.Printf("remove the parts of a completed upload: %v", err)
		}
		return struct {
			XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ CompleteMultipartUploadResult"`
			Bucket  string
			Key     string
			ETag    string
		}{Bucket: bucket, Key: key, ETag: etag(object)}, nil
	})
}

// answerSlowly runs work, which may take longer than a client waits for an
// answer. As S3 does for CompleteMultipartUpload, it then answers 200 at once,
// keeps the connection alive with blank lines, and puts the outcome, an error
// included, in the body. AWS clients read it there.
func (g *Gateway) answerSlowly(w http.ResponseWriter, r *http.Request, work func() (any, error)) {
	type outcome struct {
		value any
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		value, err := work()
		done <- outcome{value, err}
	}()
	ticker := time.NewTicker(g.keepAlive)
	defer ticker.Stop()
	started := false
	for {
		select {
		case <-ticker.C:
			if !started {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, xml.Header)
				started = true
			}
			_, _ = io.WriteString(w, "\n")
			_ = http.NewResponseController(w).Flush()
		case result := <-done:
			switch {
			case !started && result.err != nil:
				g.fail(w, r, result.err)
			case !started:
				writeXML(w, http.StatusOK, result.value)
			case result.err != nil:
				refused := g.describeError(r, result.err)
				_ = xml.NewEncoder(w).Encode(struct {
					XMLName xml.Name `xml:"Error"`
					Code    string
					Message string
				}{Code: refused.code, Message: refused.message})
			default:
				_ = xml.NewEncoder(w).Encode(result.value)
			}
			return
		}
	}
}

func (g *Gateway) abortUpload(w http.ResponseWriter, r *http.Request, bucket, key, id string) {
	u, err := g.uploads.find(bucket, key, id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	u.ending.Lock()
	defer u.ending.Unlock()
	g.uploads.mu.Lock()
	gone := u.gone
	g.uploads.mu.Unlock()
	if gone {
		g.fail(w, r, errNoSuchUpload)
		return
	}
	if err := g.uploads.remove(u); err != nil {
		g.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
