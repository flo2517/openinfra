// Package s3gateway is the S3 surface of ADR-068 §8: a server the tenant runs
// on their own machine, on loopback, that turns S3 requests into encrypted
// objects on storage nodes. It holds the tenant's keys, so it is never a shared
// or remote service.
//
// It serves the operations of ADR-055 §5 (PutObject, GetObject, HeadObject,
// DeleteObject, ListObjectsV2) and, under its amendment, multipart uploads and
// byte ranges. It answers NotImplemented to everything else, including a
// request header or parameter whose meaning it would have to drop.
package s3gateway

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// Bucket is the part of tenantobjects.Store the gateway uses.
type Bucket interface {
	List() ([]tenantobjects.Object, error)
	Stat(name string) (tenantobjects.Object, error)
	Put(ctx context.Context, name string, source io.Reader, nodes []tenantobjects.NodeAddress, replace bool) (tenantobjects.PutResult, error)
	Get(ctx context.Context, name, destination string) ([]tenantobjects.NodeFailure, error)
	GetRange(ctx context.Context, object tenantobjects.Object, offset, length uint64, sink io.Writer) ([]tenantobjects.NodeFailure, error)
	Remove(ctx context.Context, name string) ([]tenantobjects.NodeFailure, error)
}

// Config is what the gateway serves with.
type Config struct {
	Credentials Credentials
	// Directory holds one object index per bucket, <bucket>.json, and the
	// parts of unfinished uploads.
	Directory string
	// Root encrypts those parts.
	Root *tenantsecrets.Root
	// Open returns the bucket kept in the index file.
	Open func(index string) (Bucket, error)
	// Nodes are where new objects are put.
	Nodes []tenantobjects.NodeAddress
	// Log receives what a client is not told: node failures and local errors.
	Log *log.Logger
}

// Gateway is the HTTP handler.
type Gateway struct {
	config Config
	now    func() time.Time
	// writes serializes the writers of one bucket: they share an index.
	writes sync.Map
	// downloads bounds the reads that hold a connection to a node: a client
	// asks for many ranges at once, and a node takes few connections.
	downloads chan struct{}
	uploads   *uploads
	// keepAlive is how often the answer to a long completion says it is alive.
	keepAlive time.Duration
}

const maxDownloads = 4

// New checks the configuration and returns the handler.
func New(config Config) (*Gateway, error) {
	if config.Credentials.AccessKeyID == "" || config.Credentials.SecretAccessKey == "" {
		return nil, errors.New("s3gateway: credentials are required")
	}
	if config.Directory == "" || config.Open == nil || config.Root == nil {
		return nil, errors.New("s3gateway: a bucket directory, a store and the secrets root are required")
	}
	if config.Log == nil {
		config.Log = log.New(io.Discard, "", 0)
	}
	staged, err := loadUploads(filepath.Join(config.Directory, uploadsDirectory), time.Now())
	if err != nil {
		return nil, fmt.Errorf("s3gateway: read the unfinished uploads: %w", err)
	}
	return &Gateway{
		config: config, now: time.Now, uploads: staged,
		downloads: make(chan struct{}, maxDownloads), keepAlive: 10 * time.Second,
	}, nil
}

type apiError struct {
	status  int
	code    string
	message string
}

func errAccessDenied(message string) *apiError {
	return &apiError{http.StatusForbidden, "AccessDenied", message}
}

func errInvalidRequest(message string) *apiError {
	return &apiError{http.StatusBadRequest, "InvalidRequest", message}
}

func errNotImplemented(message string) *apiError {
	return &apiError{http.StatusNotImplemented, "NotImplemented", message}
}

var errNoSuchKey = &apiError{http.StatusNotFound, "NoSuchKey", "the specified key does not exist"}

func writeXML(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(value)
}

func (e *apiError) write(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		w.WriteHeader(e.status)
		return
	}
	writeXML(w, e.status, struct {
		XMLName xml.Name `xml:"Error"`
		Code    string
		Message string
	}{Code: e.code, Message: e.message})
}

// fail maps a store error to S3. What it may say about nodes and local paths
// goes to the log only.
func (g *Gateway) fail(w http.ResponseWriter, r *http.Request, err error) {
	g.describeError(r, err).write(w, r)
}

// describeError logs err and returns what the client is told about it.
func (g *Gateway) describeError(r *http.Request, err error) *apiError {
	response := &apiError{http.StatusInternalServerError, "InternalError", "the gateway failed; see its log"}
	var refused *apiError
	switch {
	case errors.As(err, &refused):
		return refused
	case errors.Is(err, tenantobjects.ErrNoSuchObject):
		response = errNoSuchKey
	case errors.Is(err, errBadDigest):
		response = &apiError{http.StatusBadRequest, "BadDigest", "the body does not match its digest"}
	case errors.Is(err, errBadFraming), errors.Is(err, io.ErrUnexpectedEOF):
		response = &apiError{http.StatusBadRequest, "IncompleteBody", "the body is cut short or malformed"}
	case errors.Is(err, tenantobjects.ErrObjectChanged):
		response = &apiError{http.StatusServiceUnavailable, "ServiceUnavailable", "the object was replaced during the read"}
	case errors.Is(err, tenantobjects.ErrObjectTooLarge):
		response = errTooLarge
	case errors.Is(err, tenantobjects.ErrQuorum):
		response = &apiError{http.StatusServiceUnavailable, "ServiceUnavailable", "not enough storage nodes hold the object"}
	case errors.Is(err, tenantobjects.ErrUnavailable):
		response = &apiError{http.StatusServiceUnavailable, "ServiceUnavailable", "no storage node can serve the object"}
	case errors.Is(err, tenantobjects.ErrLocked):
		response = &apiError{http.StatusServiceUnavailable, "SlowDown", "another process is writing this bucket"}
	}
	g.config.Log.Printf("%s %q: %v", r.Method, r.URL.Path, err)
	return response
}

// Error makes a refusal something a store operation can return.
func (e *apiError) Error() string { return e.code + ": " + e.message }

var errTooLarge = &apiError{http.StatusBadRequest, "EntityTooLarge", "objects are at most 256 MiB"}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// loopbackName reports whether the request names the gateway by address, so
// that the bucket is in the path and not in the host name.
func loopbackName(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// ServeHTTP authenticates a request, then dispatches it.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	payload, denied := g.config.Credentials.authenticate(r, g.now())
	if denied != nil {
		denied.write(w, r)
		return
	}
	if !loopbackName(r.Host) {
		errInvalidRequest("use path-style addressing on a loopback address").write(w, r)
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if !bucketName.MatchString(bucket) || strings.Contains(bucket, "..") {
		if bucket == "" {
			errNotImplemented("listing buckets is not supported").write(w, r)
			return
		}
		(&apiError{http.StatusBadRequest, "InvalidBucketName", "the bucket name is not valid"}).write(w, r)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		errInvalidRequest("malformed query string").write(w, r)
		return
	}
	operation, refused := route(r.Method, key, query)
	if unsupported := unsupportedHeader(r.Header, operation, payload); unsupported != "" {
		errNotImplemented("the header "+unsupported+" is not supported").write(w, r)
		return
	}
	if refused != nil {
		refused.write(w, r)
		return
	}
	if operation == opList {
		g.list(w, r, bucket, query)
		return
	}
	if !utf8.ValidString(key) || len(key) > 1024 {
		(&apiError{http.StatusBadRequest, "KeyTooLongError", "a key is at most 1024 bytes of UTF-8"}).write(w, r)
		return
	}
	switch operation {
	case opPut:
		g.put(w, r, bucket, key, payload)
	case opGet:
		g.get(w, r, bucket, key)
	case opHead:
		g.head(w, r, bucket, key)
	case opDelete:
		g.delete(w, r, bucket, key)
	case opCreateUpload:
		g.createUpload(w, r, bucket, key)
	case opUploadPart:
		g.uploadPart(w, r, bucket, key, query, payload)
	case opCompleteUpload:
		g.completeUpload(w, r, bucket, key, query.Get("uploadId"), payload)
	case opAbortUpload:
		g.abortUpload(w, r, bucket, key, query.Get("uploadId"))
	}
}

type operation int

const (
	opUnknown operation = iota
	opList
	opPut
	opGet
	opHead
	opDelete
	opCreateUpload
	opUploadPart
	opCompleteUpload
	opAbortUpload
)

// route names the operation a request asks for.
func route(method, key string, query url.Values) (operation, *apiError) {
	if key == "" {
		if method == http.MethodGet && query.Get("list-type") == "2" {
			return opList, nil
		}
		return opUnknown, errNotImplemented("this bucket operation is not supported")
	}
	// SDKs name the operation in x-id; any other parameter asks for more.
	var parameters []string
	for name := range query {
		if name != "x-id" {
			parameters = append(parameters, name)
		}
	}
	slices.Sort(parameters)
	switch method + " " + strings.Join(parameters, "&") {
	case "PUT ":
		return opPut, nil
	case "GET ":
		return opGet, nil
	case "HEAD ":
		return opHead, nil
	case "DELETE ":
		return opDelete, nil
	case "POST uploads":
		return opCreateUpload, nil
	case "PUT partNumber&uploadId":
		return opUploadPart, nil
	case "POST uploadId":
		return opCompleteUpload, nil
	case "DELETE uploadId":
		return opAbortUpload, nil
	}
	if len(parameters) > 0 {
		return opUnknown, errNotImplemented("the parameters " + strings.Join(parameters, ", ") + " are not supported")
	}
	return opUnknown, errNotImplemented("this operation is not supported")
}

// unsupportedHeader returns a header of the request that asks for something the
// gateway does not do. Ignoring it would be a silent partial success.
func unsupportedHeader(header http.Header, op operation, payload string) string {
	// A chunked body is read on the two operations that store one.
	chunked := payload == streamingUnsigned && (op == opPut || op == opUploadPart)
	for name, values := range header {
		lower := strings.ToLower(name)
		switch lower {
		case "x-amz-date", "x-amz-content-sha256", "x-amz-user-agent",
			"x-amz-sdk-checksum-algorithm", "x-amz-checksum-mode":
			continue
		case "x-amz-decoded-content-length", "x-amz-trailer":
			if chunked {
				continue
			}
		case "content-encoding":
			if chunked && len(values) == 1 && values[0] == "aws-chunked" {
				continue
			}
			return lower
		case "range", "if-match":
			if op == opGet {
				continue
			}
			return lower
		case "x-amz-mp-object-size":
			if op == opCompleteUpload {
				continue
			}
		case "if-none-match", "if-modified-since", "if-unmodified-since",
			"cache-control", "content-disposition", "expires":
			return lower
		}
		if strings.HasPrefix(lower, "x-amz-") && !strings.HasPrefix(lower, "x-amz-checksum-") {
			return lower
		}
	}
	return ""
}

func (g *Gateway) indexPath(bucket string) string {
	return filepath.Join(g.config.Directory, bucket+".json")
}

func (g *Gateway) open(bucket string) (Bucket, error) {
	return g.config.Open(g.indexPath(bucket))
}

func (g *Gateway) lock(bucket string) func() {
	lock, _ := g.writes.LoadOrStore(bucket, &sync.Mutex{})
	mutex, _ := lock.(*sync.Mutex)
	mutex.Lock()
	return mutex.Unlock
}

func (g *Gateway) warn(failed []tenantobjects.NodeFailure) {
	for _, failure := range failed {
		g.config.Log.Printf("node: %v", failure)
	}
}

func etag(object tenantobjects.Object) string {
	return `"` + hex.EncodeToString(object.BlobID) + `"`
}

func (g *Gateway) put(w http.ResponseWriter, r *http.Request, bucket, key, payload string) {
	length, refused := bodyLength(r, payload)
	if refused != nil {
		refused.write(w, r)
		return
	}
	if length > tenantobjects.MaxObjectSize {
		errTooLarge.write(w, r)
		return
	}
	body, refused := verify(limitBody(w, r, tenantobjects.MaxObjectSize), payload, r.Header)
	if refused != nil {
		refused.write(w, r)
		return
	}
	store, err := g.open(bucket)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	defer g.lock(bucket)()
	result, err := store.Put(r.Context(), key, body, g.config.Nodes, true)
	g.warn(result.Failures)
	g.warn(result.Stale)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	object, err := store.Stat(key)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(object))
	w.WriteHeader(http.StatusOK)
}

// bodyLength is the length of the content a request carries, -1 if it does not
// say.
func bodyLength(r *http.Request, payload string) (int64, *apiError) {
	if payload == streamingUnsigned {
		return decodedLength(r.Header)
	}
	return r.ContentLength, nil
}

// limitBody bounds the bytes read off the connection for content of at most
// size bytes: a chunked body carries its framing on top.
func limitBody(w http.ResponseWriter, r *http.Request, size int64) io.ReadCloser {
	return http.MaxBytesReader(w, r.Body, size+size/64+64<<10)
}

func describe(w http.ResponseWriter, object tenantobjects.Object) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Length", strconv.FormatUint(object.Size, 10))
	w.Header().Set("ETag", etag(object))
	w.Header().Set("Last-Modified", object.Modified.UTC().Format(http.TimeFormat))
}

func (g *Gateway) head(w http.ResponseWriter, r *http.Request, bucket, key string) {
	store, err := g.open(bucket)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	object, err := store.Stat(key)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	describe(w, object)
}

// get downloads and verifies what was asked before the first byte of the
// answer, so that a client never receives part of it as a success. The
// plaintext passes through a private directory beside the index.
func (g *Gateway) get(w http.ResponseWriter, r *http.Request, bucket, key string) {
	store, err := g.open(bucket)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	object, err := store.Stat(key)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	if !matches(r, object) {
		errPreconditionFailed.write(w, r)
		return
	}
	offset, length, partial, refused := parseRange(r.Header.Get("Range"), object.Size)
	if refused != nil {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", object.Size))
		refused.write(w, r)
		return
	}
	select {
	case g.downloads <- struct{}{}:
		defer func() { <-g.downloads }()
	case <-r.Context().Done():
		return
	}
	directory, err := os.MkdirTemp(g.config.Directory, downloadPrefix+"*")
	if err != nil {
		g.fail(w, r, err)
		return
	}
	defer func() { _ = os.RemoveAll(directory) }()
	destination := filepath.Join(directory, "object")
	var failed []tenantobjects.NodeFailure
	if partial {
		failed, err = getRange(r.Context(), store, object, offset, length, destination)
	} else {
		failed, err = store.Get(r.Context(), key, destination)
	}
	g.warn(failed)
	if errors.Is(err, tenantobjects.ErrObjectChanged) && r.Header.Get("If-Match") != "" {
		errPreconditionFailed.write(w, r)
		return
	}
	if err != nil {
		g.fail(w, r, err)
		return
	}
	file, err := os.Open(destination) //nolint:gosec // a path this function made
	if err != nil {
		g.fail(w, r, err)
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		g.fail(w, r, err)
		return
	}
	size := uint64(info.Size()) //nolint:gosec // a file size is not negative
	if !partial {
		// The object may have been replaced since Stat: describe the bytes
		// read.
		if current, err := store.Stat(key); err == nil {
			object = current
		}
		object.Size = size
		if !matches(r, object) {
			errPreconditionFailed.write(w, r)
			return
		}
		describe(w, object)
		_, _ = io.Copy(w, file)
		return
	}
	total := object.Size
	object.Size = size
	describe(w, object)
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+length-1, total))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = io.Copy(w, file)
}

const downloadPrefix = ".get-"

// RemoveLeftovers deletes the plaintext a killed gateway may have left in
// directory.
func RemoveLeftovers(directory string) error {
	leftovers, err := filepath.Glob(filepath.Join(directory, downloadPrefix+"*"))
	if err != nil {
		return err
	}
	for _, path := range leftovers {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) delete(w http.ResponseWriter, r *http.Request, bucket, key string) {
	store, err := g.open(bucket)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	defer g.lock(bucket)()
	failed, err := store.Remove(r.Context(), key)
	g.warn(failed)
	// S3 answers a delete of an absent key with success.
	if err != nil && !errors.Is(err, tenantobjects.ErrNoSuchObject) {
		g.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type listedObject struct {
	Key          string
	LastModified string
	ETag         string
	Size         uint64
	StorageClass string
}

type listResult struct {
	XMLName               xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
	Name                  string
	Prefix                string
	KeyCount              int
	MaxKeys               int
	EncodingType          string `xml:",omitempty"`
	IsTruncated           bool
	ContinuationToken     string         `xml:",omitempty"`
	NextContinuationToken string         `xml:",omitempty"`
	Contents              []listedObject `xml:",omitempty"`
}

const maxKeys = 1000

func (g *Gateway) list(w http.ResponseWriter, r *http.Request, bucket string, query url.Values) {
	for name := range query {
		switch name {
		case "list-type", "prefix", "continuation-token", "max-keys", "encoding-type", "x-id":
		case "delimiter":
			if query.Get(name) != "" {
				errNotImplemented("delimiter is not supported; list recursively").write(w, r)
				return
			}
		case "fetch-owner":
			if query.Get(name) != "false" {
				errNotImplemented("fetch-owner is not supported").write(w, r)
				return
			}
		default:
			errNotImplemented("the parameter "+name+" is not supported").write(w, r)
			return
		}
	}
	result := listResult{
		Name: bucket, Prefix: query.Get("prefix"), MaxKeys: maxKeys,
		EncodingType: query.Get("encoding-type"), ContinuationToken: query.Get("continuation-token"),
	}
	if result.EncodingType != "" && result.EncodingType != "url" {
		errInvalidRequest("encoding-type must be url").write(w, r)
		return
	}
	if value := query.Get("max-keys"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			errInvalidRequest("max-keys must be a number").write(w, r)
			return
		}
		result.MaxKeys = min(n, maxKeys)
	}
	// The token is the last key of the previous page.
	after, err := base64.RawURLEncoding.DecodeString(result.ContinuationToken)
	if err != nil {
		errInvalidRequest("unknown continuation token").write(w, r)
		return
	}
	store, err := g.open(bucket)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	objects, err := store.List()
	if err != nil {
		g.fail(w, r, err)
		return
	}
	// List returns names in byte order, which is S3's order.
	objects = slices.DeleteFunc(objects, func(object tenantobjects.Object) bool {
		return !strings.HasPrefix(object.Name, result.Prefix) || (len(after) > 0 && object.Name <= string(after))
	})
	if len(objects) > result.MaxKeys {
		objects = objects[:result.MaxKeys]
		if len(objects) > 0 {
			result.IsTruncated = true
			result.NextContinuationToken = base64.RawURLEncoding.EncodeToString([]byte(objects[len(objects)-1].Name))
		}
	}
	written := func(value string) string {
		if result.EncodingType == "url" {
			return encode(value, true)
		}
		return value
	}
	for _, object := range objects {
		result.Contents = append(result.Contents, listedObject{
			Key:          written(object.Name),
			LastModified: object.Modified.UTC().Format("2006-01-02T15:04:05.000Z"),
			ETag:         etag(object),
			Size:         object.Size,
			StorageClass: "STANDARD",
		})
	}
	result.Prefix = written(result.Prefix)
	result.KeyCount = len(result.Contents)
	writeXML(w, http.StatusOK, result)
}
