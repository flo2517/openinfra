package s3gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/pkg/tenantobjects"
)

func (f *fixture) create(path string) string {
	f.t.Helper()
	w := f.do(http.MethodPost, path+"?uploads", "")
	f.expect(w, http.StatusOK, "<UploadId>")
	return strings.Split(strings.Split(w.Body.String(), "<UploadId>")[1], "<")[0]
}

// part uploads one part and returns its ETag.
func (f *fixture) part(path, id string, number int, body string) string {
	f.t.Helper()
	w := f.do(http.MethodPut, fmt.Sprintf("%s?partNumber=%d&uploadId=%s", path, number, id), body)
	f.expect(w, http.StatusOK, "")
	sum := sha256.Sum256([]byte(body))
	if got := w.Header().Get("ETag"); got != `"`+hex.EncodeToString(sum[:])+`"` {
		f.t.Fatalf("ETag %s", got)
	}
	return w.Header().Get("ETag")
}

func partXML(etags map[int]string, numbers ...int) string {
	out := "<CompleteMultipartUpload>"
	for _, number := range numbers {
		out += fmt.Sprintf("<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>", number, etags[number])
	}
	return out + "</CompleteMultipartUpload>"
}

// onDisk is every byte the gateway keeps under its directory.
func (f *fixture) onDisk() []byte {
	f.t.Helper()
	var all []byte
	err := filepath.WalkDir(f.directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm() != 0o600 {
			f.t.Errorf("%s has mode %v", path, info.Mode())
		}
		blob, err := os.ReadFile(path)
		all = append(all, blob...)
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return all
}

func (f *fixture) staged() []string {
	f.t.Helper()
	found, err := filepath.Glob(filepath.Join(f.directory, uploadsDirectory, "*"))
	if err != nil {
		f.t.Fatal(err)
	}
	return found
}

func TestMultipartUploadSurvivesARestart(t *testing.T) {
	f := newFixture(t)
	id := f.create("/bucket/dir/k")
	first := strings.Repeat("first secret ", 100_000)
	etags := map[int]string{1: f.part("/bucket/dir/k", id, 1, first)}
	// A part sent again replaces the earlier one.
	f.part("/bucket/dir/k", id, 2, "lost")
	etags[2] = f.part("/bucket/dir/k", id, 2, "second secret")
	if bytes.Contains(f.onDisk(), []byte("secret")) {
		t.Fatal("a part waits in the clear")
	}
	f.restart()
	etags[3] = f.part("/bucket/dir/k", id, 3, "third")
	// The upload belongs to one bucket and key.
	f.expect(f.do(http.MethodPost, "/bucket/other?uploadId="+id, partXML(etags, 1)), http.StatusNotFound, "NoSuchUpload")
	f.expect(f.do(http.MethodPost, "/bucket2/dir/k?uploadId="+id, partXML(etags, 1)), http.StatusNotFound, "NoSuchUpload")
	if f.bucket.puts != 0 {
		t.Fatal("stored before completion")
	}
	want := first + "second secret" + "third"
	w := f.do(http.MethodPost, "/bucket/dir/k?uploadId="+id, partXML(etags, 1, 2, 3),
		"X-Amz-Mp-Object-Size", strconv.Itoa(len(want)))
	f.expect(w, http.StatusOK, "CompleteMultipartUploadResult")
	object := f.bucket.object("dir/k")
	f.expect(w, http.StatusOK, hex.EncodeToString(object.BlobID))
	if string(f.bucket.objects["dir/k"]) != want {
		t.Fatalf("stored %d bytes", len(f.bucket.objects["dir/k"]))
	}
	if left := f.staged(); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	f.expect(f.do(http.MethodPost, "/bucket/dir/k?uploadId="+id, partXML(etags, 1)), http.StatusNotFound, "NoSuchUpload")
}

func TestCompletionChecksEveryPart(t *testing.T) {
	f := newFixture(t)
	id := f.create("/bucket/k")
	etags := map[int]string{1: f.part("/bucket/k", id, 1, "one"), 2: f.part("/bucket/k", id, 2, "two")}
	complete := func(body string, headers ...string) *httptest.ResponseRecorder {
		return f.do(http.MethodPost, "/bucket/k?uploadId="+id, body, headers...)
	}
	f.expect(complete(partXML(etags, 2, 1)), http.StatusBadRequest, "InvalidPartOrder")
	f.expect(complete(partXML(etags, 1, 1)), http.StatusBadRequest, "InvalidPartOrder")
	f.expect(complete(partXML(etags, 1, 3)), http.StatusBadRequest, "InvalidPart")
	f.expect(complete(partXML(map[int]string{1: etags[2]}, 1)), http.StatusBadRequest, "InvalidPart")
	f.expect(complete("<CompleteMultipartUpload/>"), http.StatusBadRequest, "MalformedXML")
	f.expect(complete("not xml"), http.StatusBadRequest, "MalformedXML")
	f.expect(complete(partXML(etags, 1, 2), "X-Amz-Mp-Object-Size", "7"), http.StatusBadRequest, "x-amz-mp-object-size")
	sum := func(body string) string {
		return base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(body))))
	}
	withChecksums := func(one, two string) string {
		return "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etags[1] + "</ETag><ChecksumCRC32>" +
			one + "</ChecksumCRC32></Part><Part><PartNumber>2</PartNumber><ETag>" + etags[2] +
			"</ETag><ChecksumCRC32>" + two + "</ChecksumCRC32></Part></CompleteMultipartUpload>"
	}
	f.expect(complete(withChecksums(sum("one"), sum("one"))), http.StatusBadRequest, "InvalidPart")
	f.expect(complete(partXML(etags, 1, 2), "X-Amz-Checksum-Crc32", sum("else")), http.StatusBadRequest, "BadDigest")

	// A part changed on disk is refused.
	sealed, err := filepath.Glob(filepath.Join(f.directory, uploadsDirectory, id, "data-*"))
	if err != nil || len(sealed) != 2 {
		t.Fatal(sealed, err)
	}
	original, err := os.ReadFile(sealed[0])
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(original)
	damaged[10] ^= 1
	if err := os.WriteFile(sealed[0], damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	f.expect(complete(partXML(etags, 1, 2)), http.StatusInternalServerError, "InternalError")
	if err := os.WriteFile(sealed[0], original, 0o600); err != nil {
		t.Fatal(err)
	}
	if f.bucket.puts != 0 {
		t.Fatal("a refused completion stored an object")
	}
	// The upload is still there to complete; a part left out is dropped.
	f.expect(complete(withChecksums(sum("one"), sum("two"))), http.StatusOK, "CompleteMultipartUploadResult")
	if string(f.bucket.objects["k"]) != "onetwo" {
		t.Fatalf("stored %q", f.bucket.objects["k"])
	}
}

func TestAbortRemovesTheParts(t *testing.T) {
	f := newFixture(t)
	id := f.create("/bucket/k")
	f.part("/bucket/k", id, 1, "one")
	f.expect(f.do(http.MethodDelete, "/bucket/other?uploadId="+id, ""), http.StatusNotFound, "NoSuchUpload")
	f.expect(f.do(http.MethodDelete, "/bucket/k?uploadId="+id+"&x-id=AbortMultipartUpload", ""), http.StatusNoContent, "")
	if left := f.staged(); len(left) != 0 || f.bucket.puts != 0 {
		t.Fatal(left, f.bucket.puts)
	}
	f.expect(f.do(http.MethodPut, "/bucket/k?partNumber=2&uploadId="+id, "two"), http.StatusNotFound, "NoSuchUpload")
	f.expect(f.do(http.MethodDelete, "/bucket/k?uploadId="+id, ""), http.StatusNotFound, "NoSuchUpload")
}

func TestUnfinishedUploadsAreBounded(t *testing.T) {
	f := newFixture(t)
	free := uint64(1 << 40)
	f.gateway.uploads.free = func(string) (uint64, bool, error) { return free, true, nil }
	id := f.create("/bucket/k")
	u, err := f.gateway.uploads.find("bucket", "k", id)
	if err != nil {
		t.Fatal(err)
	}
	// Room is taken before the bytes arrive: parts sent at once cannot pass
	// the bounds together.
	release, err := f.gateway.uploads.reserve(u, 1, tenantobjects.MaxObjectSize-4)
	if err != nil {
		t.Fatal(err)
	}
	f.expect(f.do(http.MethodPut, "/bucket/k?partNumber=2&uploadId="+id, "five!"), http.StatusBadRequest, "EntityTooLarge")
	f.part("/bucket/k", id, 2, "four")
	// Four uploads near the limit fill what unfinished uploads may hold: on
	// disk a part takes its padded size.
	var releases []func()
	for range 2 {
		other, err := f.gateway.uploads.find("bucket", "k", f.create("/bucket/k"))
		if err != nil {
			t.Fatal(err)
		}
		again, err := f.gateway.uploads.reserve(other, 1, 250<<20)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, again)
	}
	last := f.create("/bucket/k")
	other, err := f.gateway.uploads.find("bucket", "k", last)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.gateway.uploads.reserve(other, 1, 200<<20); !errors.Is(err, errStagingFull) {
		t.Fatal(err)
	}
	release()
	for _, give := range releases {
		give()
	}
	free = freeReserve
	f.expect(f.do(http.MethodPut, "/bucket/k?partNumber=1&uploadId="+last, "x"), http.StatusServiceUnavailable, "free disk")
	for open := len(f.gateway.uploads.open); open < maxOpenUploads; open++ {
		f.create("/bucket/k")
	}
	f.expect(f.do(http.MethodPost, "/bucket/k?uploads", ""), http.StatusServiceUnavailable, "SlowDown")

	for _, number := range []string{"0", "10001", "x"} {
		w := f.do(http.MethodPut, "/bucket/k?partNumber="+number+"&uploadId="+id, "x")
		f.expect(w, http.StatusBadRequest, "InvalidArgument")
	}
}

func TestStaleAndUnfinishedFilesAreRemoved(t *testing.T) {
	f := newFixture(t)
	old, kept := f.create("/bucket/old"), f.create("/bucket/kept")
	f.part("/bucket/kept", kept, 1, "one")
	directory := filepath.Join(f.directory, uploadsDirectory)
	half := filepath.Join(directory, kept, "data-half")
	if err := os.WriteFile(half, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-uploadLifetime - time.Hour)
	if err := os.Chtimes(filepath.Join(directory, old), past, past); err != nil {
		t.Fatal(err)
	}
	f.create("/bucket/new") // expires what is stale
	f.expect(f.do(http.MethodDelete, "/bucket/old?uploadId="+old, ""), http.StatusNotFound, "NoSuchUpload")
	f.restart()
	if _, err := os.Stat(half); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a half-written part was kept")
	}
	if err := os.Chtimes(filepath.Join(directory, kept), past, past); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.expect(f.do(http.MethodDelete, "/bucket/kept?uploadId="+kept, ""), http.StatusNotFound, "NoSuchUpload")
	if left := f.staged(); len(left) != 1 {
		t.Fatal(left)
	}
}

// slowBucket takes longer to store than the gateway waits to say it is alive.
type slowBucket struct {
	*memoryBucket
	wait time.Duration
	err  error
}

func (b slowBucket) Put(ctx context.Context, name string, source io.Reader, nodes []tenantobjects.NodeAddress,
	replace bool) (tenantobjects.PutResult, error) {
	time.Sleep(b.wait)
	if b.err != nil {
		return tenantobjects.PutResult{}, b.err
	}
	return b.memoryBucket.Put(ctx, name, source, nodes, replace)
}

func TestALongCompletionKeepsTheConnectionAlive(t *testing.T) {
	for name, failure := range map[string]error{"stored": nil, "refused": tenantobjects.ErrQuorum} {
		f := newFixture(t)
		f.gateway.keepAlive = time.Millisecond
		f.gateway.config.Open = func(string) (Bucket, error) { return slowBucket{f.bucket, 30 * time.Millisecond, failure}, nil }
		id := f.create("/bucket/k")
		etags := map[int]string{1: f.part("/bucket/k", id, 1, "one")}
		w := f.do(http.MethodPost, "/bucket/k?uploadId="+id, partXML(etags, 1))
		want := "CompleteMultipartUploadResult"
		if failure != nil {
			want = "<Code>ServiceUnavailable</Code>"
		}
		f.expect(w, http.StatusOK, want)
		if !strings.HasPrefix(w.Body.String(), "<?xml") || !strings.Contains(w.Body.String(), "?>\n\n") {
			t.Fatalf("%s: %q", name, w.Body)
		}
		// A refused completion keeps the parts.
		if (len(f.staged()) == 1) != (failure != nil) {
			t.Fatal(name, f.staged())
		}
	}
}

// chunked sends content as an AWS client does by default.
func (f *fixture) chunked(target string, raw string, declared int, headers ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:9000"+target, strings.NewReader(raw))
	r.Header.Set("Content-Encoding", "aws-chunked")
	r.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(declared))
	r.Header.Set("X-Amz-Trailer", "x-amz-checksum-crc32")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	sign(r, streamingUnsigned)
	w := httptest.NewRecorder()
	f.gateway.ServeHTTP(w, r)
	return w
}

func TestChunkedBodyWithATrailingChecksum(t *testing.T) {
	f := newFixture(t)
	sum := base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte("hello world"))))
	body := "6\r\nhello \r\n5\r\nworld\r\n0\r\nx-amz-checksum-crc32:" + sum + "\r\n\r\n"
	f.expect(f.chunked("/bucket/k", body, 11), http.StatusOK, "")
	if string(f.bucket.objects["k"]) != "hello world" {
		t.Fatalf("%q", f.bucket.objects["k"])
	}
	id := f.create("/bucket/big")
	f.expect(f.chunked("/bucket/big?partNumber=1&uploadId="+id, body, 11), http.StatusOK, "")

	for name, c := range map[string]struct {
		raw      string
		declared int
		want     string
	}{
		"another checksum":   {strings.Replace(body, "world", "w0rld", 1), 11, "BadDigest"},
		"a longer length":    {body, 12, "BadDigest"},
		"a shorter length":   {body, 10, "IncompleteBody"},
		"cut in a chunk":     {body[:5], 11, "IncompleteBody"},
		"no last chunk":      {body[:21], 11, "IncompleteBody"},
		"no empty line":      {body[:len(body)-2], 11, "IncompleteBody"},
		"something after":    {body + "x", 11, "IncompleteBody"},
		"a signed chunk":     {"b;chunk-signature=0\r\nhello world\r\n0\r\n\r\n", 11, "IncompleteBody"},
		"a chunk too long":   {"5\r\nhello world\r\n0\r\n\r\n", 11, "IncompleteBody"},
		"no trailer":         {"b\r\nhello world\r\n0\r\n\r\n", 11, "IncompleteBody"},
		"another trailer":    {strings.Replace(body, "crc32:", "sha1:", 1), 11, "IncompleteBody"},
		"a line without end": {strings.Repeat("0", maxLine+1), 11, "IncompleteBody"},
	} {
		w := f.chunked("/bucket/bad", c.raw, c.declared)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if _, stored := f.bucket.objects["bad"]; stored {
		t.Fatal("a refused body was stored")
	}
}

func TestAPartThatDoesNotMatchIsNotKept(t *testing.T) {
	f := newFixture(t)
	id := f.create("/bucket/k")
	f.expect(f.do(http.MethodPut, "/bucket/k?partNumber=1&uploadId="+id, "hello", "X-Amz-Checksum-Crc32", "AAAAAA=="),
		http.StatusBadRequest, "BadDigest")
	files, err := os.ReadDir(filepath.Join(f.directory, uploadsDirectory, id))
	if err != nil || len(files) != 1 || files[0].Name() != uploadFile {
		t.Fatal(files, err)
	}
}

func TestByteRanges(t *testing.T) {
	f := newFixture(t)
	f.bucket.objects["k"] = []byte("0123456789")
	etag := f.do(http.MethodHead, "/bucket/k", "").Header().Get("ETag")
	for header, want := range map[string][2]string{
		"bytes=0-0":   {"0", "bytes 0-0/10"},
		"bytes=2-5":   {"2345", "bytes 2-5/10"},
		"bytes=8-":    {"89", "bytes 8-9/10"},
		"bytes=8-100": {"89", "bytes 8-9/10"},
		"bytes=-3":    {"789", "bytes 7-9/10"},
		"bytes=-30":   {"0123456789", "bytes 0-9/10"},
	} {
		w := f.do(http.MethodGet, "/bucket/k", "", "Range", header, "If-Match", etag)
		if w.Code != http.StatusPartialContent || w.Body.String() != want[0] ||
			w.Header().Get("Content-Range") != want[1] || w.Header().Get("Content-Length") != strconv.Itoa(len(want[0])) ||
			w.Header().Get("ETag") != etag {
			t.Errorf("%s: %d %q %v", header, w.Code, w.Body, w.Header())
		}
	}
	for _, header := range []string{"bytes=10-", "bytes=5-4", "bytes=-0", "bytes=a-b", "bytes=-"} {
		w := f.do(http.MethodGet, "/bucket/k", "", "Range", header)
		if w.Code != http.StatusRequestedRangeNotSatisfiable || w.Header().Get("Content-Range") != "bytes */10" {
			t.Errorf("%s: %d %s %v", header, w.Code, w.Body, w.Header())
		}
	}
	f.expect(f.do(http.MethodGet, "/bucket/k", "", "If-Match", etag), http.StatusOK, "0123456789")
	f.expect(f.do(http.MethodGet, "/bucket/k", "", "If-Match", `"other"`), http.StatusPreconditionFailed, "PreconditionFailed")
	f.expect(f.do(http.MethodGet, "/bucket/k", "", "If-Match", `"other"`, "Range", "bytes=0-1"),
		http.StatusPreconditionFailed, "PreconditionFailed")
	f.expect(f.do(http.MethodGet, "/bucket/nope", "", "Range", "bytes=0-1"), http.StatusNotFound, "NoSuchKey")
	if left, _ := os.ReadDir(f.directory); len(left) != 0 {
		t.Fatalf("plaintext left behind: %v", left)
	}
}
