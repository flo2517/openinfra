package s3gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// The GET Object example of the AWS documentation "Authenticating Requests:
// Using the Authorization Header (AWS Signature Version 4)".
func TestAuthenticateTheAWSDocumentationExample(t *testing.T) {
	credentials := Credentials{"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	empty := sha256.Sum256(nil)
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://examplebucket.s3.amazonaws.com/test.txt", nil)
		r.Header.Set("Range", "bytes=0-9")
		r.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(empty[:]))
		r.Header.Set("X-Amz-Date", "20130524T000000Z")
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"+
			"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"+
			"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
		return r
	}
	at := time.Date(2013, 5, 24, 0, 1, 0, 0, time.UTC)
	if _, denied := credentials.authenticate(request(), at); denied != nil {
		t.Fatal(denied.code, denied.message)
	}
	for name, change := range map[string]func(*http.Request){
		"another path":            func(r *http.Request) { r.URL.Path = "/other.txt" },
		"another method":          func(r *http.Request) { r.Method = http.MethodDelete },
		"a changed signed header": func(r *http.Request) { r.Header.Set("Range", "bytes=0-99") },
		"an added amz header":     func(r *http.Request) { r.Header.Set("X-Amz-Acl", "public-read") },
		"an added parameter":      func(r *http.Request) { r.URL.RawQuery = "acl" },
		"no authorization":        func(r *http.Request) { r.Header.Del("Authorization") },
	} {
		r := request()
		change(r)
		if _, denied := credentials.authenticate(r, at); denied == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, denied := credentials.authenticate(request(), at.Add(time.Hour)); denied == nil {
		t.Error("an old request was accepted")
	}
}

type memoryBucket struct {
	objects map[string][]byte
	puts    int
	// duringGet, when set, runs once inside Get, before the bytes are read.
	duringGet func()
}

func (b *memoryBucket) object(name string) tenantobjects.Object {
	sum := sha256.Sum256(b.objects[name])
	return tenantobjects.Object{Name: name, Size: uint64(len(b.objects[name])), BlobID: sum[:], Modified: time.Unix(1_700_000_000, 0)}
}

func (b *memoryBucket) List() ([]tenantobjects.Object, error) {
	var names []string
	for name := range b.objects {
		names = append(names, name)
	}
	slices.Sort(names)
	objects := []tenantobjects.Object{}
	for _, name := range names {
		objects = append(objects, b.object(name))
	}
	return objects, nil
}

func (b *memoryBucket) Stat(name string) (tenantobjects.Object, error) {
	if _, ok := b.objects[name]; !ok {
		return tenantobjects.Object{}, tenantobjects.ErrNoSuchObject
	}
	return b.object(name), nil
}

func (b *memoryBucket) Put(_ context.Context, name string, source io.Reader, _ []tenantobjects.NodeAddress, _ bool) (tenantobjects.PutResult, error) {
	data, err := io.ReadAll(source)
	if err != nil {
		return tenantobjects.PutResult{}, err
	}
	b.objects[name] = data
	b.puts++
	return tenantobjects.PutResult{}, nil
}

func (b *memoryBucket) Get(_ context.Context, name, destination string) ([]tenantobjects.NodeFailure, error) {
	if name == "unavailable" {
		return nil, tenantobjects.ErrUnavailable
	}
	if hook := b.duringGet; hook != nil {
		b.duringGet = nil
		hook()
	}
	return nil, os.WriteFile(destination, b.objects[name], 0o600)
}

func (b *memoryBucket) GetRange(_ context.Context, object tenantobjects.Object, offset, length uint64,
	sink io.Writer) ([]tenantobjects.NodeFailure, error) {
	_, err := sink.Write(b.objects[object.Name][offset : offset+length])
	return nil, err
}

func (b *memoryBucket) Remove(_ context.Context, name string) ([]tenantobjects.NodeFailure, error) {
	if _, ok := b.objects[name]; !ok {
		return nil, tenantobjects.ErrNoSuchObject
	}
	delete(b.objects, name)
	return nil, nil
}

var testCredentials = Credentials{"OITEST", "0123456789012345678901234567890123456789"}

// sign signs r the way an SDK does, over host and every x-amz- header.
func sign(r *http.Request, payload string) {
	now := time.Now().UTC()
	r.Header.Set("X-Amz-Date", now.Format(amzTime))
	r.Header.Set("X-Amz-Content-Sha256", payload)
	signed := []string{"host"}
	for name := range r.Header {
		if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-amz-") {
			signed = append(signed, lower)
		}
	}
	slices.Sort(signed)
	headers := ""
	for _, name := range signed {
		value, _ := headerValue(r, name)
		headers += name + ":" + value + "\n"
	}
	query, _ := canonicalQuery(r.URL.RawQuery)
	canonical := strings.Join([]string{r.Method, encode(r.URL.Path, true), query, headers, strings.Join(signed, ";"), payload}, "\n")
	digest := sha256.Sum256([]byte(canonical))
	date := now.Format("20060102")
	scope := date + "/us-east-1/s3/" + terminator
	key := []byte("AWS4" + testCredentials.SecretAccessKey)
	for _, part := range strings.Split(scope, "/") {
		key = mac(key, part)
	}
	signature := mac(key, strings.Join([]string{algorithm, now.Format(amzTime), scope, hex.EncodeToString(digest[:])}, "\n"))
	r.Header.Set("Authorization", algorithm+" Credential="+testCredentials.AccessKeyID+"/"+scope+
		", SignedHeaders="+strings.Join(signed, ";")+", Signature="+hex.EncodeToString(signature))
}

type fixture struct {
	t         *testing.T
	gateway   *Gateway
	bucket    *memoryBucket
	directory string
	root      *tenantsecrets.Root
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, bucket: &memoryBucket{objects: map[string][]byte{}}, directory: t.TempDir()}
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	f.root = root
	f.restart()
	return f
}

// restart replaces the gateway with a new one over the same directory.
func (f *fixture) restart() {
	f.t.Helper()
	gateway, err := New(Config{
		Credentials: testCredentials, Directory: f.directory, Root: f.root,
		Open: func(string) (Bucket, error) { return f.bucket, nil },
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.gateway = gateway
}

func (f *fixture) do(method, target, body string, headers ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1:9000"+target, strings.NewReader(body))
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	sum := sha256.Sum256([]byte(body))
	sign(r, hex.EncodeToString(sum[:]))
	w := httptest.NewRecorder()
	f.gateway.ServeHTTP(w, r)
	return w
}

func (f *fixture) expect(w *httptest.ResponseRecorder, status int, contains string) {
	f.t.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), contains) {
		f.t.Fatalf("got %d %s, want %d with %q", w.Code, w.Body, status, contains)
	}
}

func TestPutGetHeadDelete(t *testing.T) {
	f := newFixture(t)
	key := "/photos/a%20dir/%C3%A9%2Bx.txt"
	put := f.do(http.MethodPut, key, "hello")
	f.expect(put, http.StatusOK, "")
	etag := put.Header().Get("ETag")
	if etag == "" || string(f.bucket.objects["a dir/é+x.txt"]) != "hello" {
		t.Fatalf("stored %v with ETag %q", f.bucket.objects, etag)
	}
	head := f.do(http.MethodHead, key, "")
	if head.Code != http.StatusOK || head.Header().Get("Content-Length") != "5" || head.Header().Get("ETag") != etag {
		t.Fatalf("%d %v", head.Code, head.Header())
	}
	f.expect(f.do(http.MethodGet, key+"?x-id=GetObject", ""), http.StatusOK, "hello")
	if left, _ := os.ReadDir(f.directory); len(left) != 0 {
		t.Fatalf("plaintext left behind: %v", left)
	}
	f.expect(f.do(http.MethodDelete, key, ""), http.StatusNoContent, "")
	f.expect(f.do(http.MethodDelete, key, ""), http.StatusNoContent, "")
	f.expect(f.do(http.MethodGet, key, ""), http.StatusNotFound, "<Code>NoSuchKey</Code>")
	if head := f.do(http.MethodHead, key, ""); head.Code != http.StatusNotFound || head.Body.Len() != 0 {
		t.Fatalf("%d %s", head.Code, head.Body)
	}
}

// The bytes of one version are never sent with the ETag of another.
func TestAnObjectReplacedDuringAReadIsRefused(t *testing.T) {
	f := newFixture(t)
	etag := f.do(http.MethodPut, "/bucket/k", "first").Header().Get("ETag")
	replace := func() { f.bucket.objects["k"] = []byte("second") }

	f.bucket.duringGet = replace
	f.expect(f.do(http.MethodGet, "/bucket/k", ""), http.StatusServiceUnavailable, "replaced during the read")

	// With If-Match the client named a version that is gone: a retry cannot help.
	f.bucket.objects["k"] = []byte("first")
	f.bucket.duringGet = replace
	f.expect(f.do(http.MethodGet, "/bucket/k", "", "If-Match", etag), http.StatusPreconditionFailed, "PreconditionFailed")

	f.expect(f.do(http.MethodGet, "/bucket/k", ""), http.StatusOK, "second")
}

func TestABodyThatDoesNotMatchIsNotStored(t *testing.T) {
	f := newFixture(t)
	r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:9000/b-1/k", strings.NewReader("tampered"))
	sum := sha256.Sum256([]byte("original"))
	sign(r, hex.EncodeToString(sum[:]))
	w := httptest.NewRecorder()
	f.gateway.ServeHTTP(w, r)
	f.expect(w, http.StatusBadRequest, "BadDigest")
	// A checksum header is checked too.
	f.expect(f.do(http.MethodPut, "/b-1/k", "hello", "X-Amz-Checksum-Crc32", "AAAAAA=="), http.StatusBadRequest, "BadDigest")
	f.expect(f.do(http.MethodPut, "/b-1/k", "hello", "X-Amz-Checksum-Crc32", "NhCmhg=="), http.StatusOK, "")
	if f.bucket.puts != 1 {
		t.Fatalf("%d puts", f.bucket.puts)
	}
}

func TestWhatIsNotServedSaysSoAndChangesNothing(t *testing.T) {
	f := newFixture(t)
	f.bucket.objects["k"] = []byte("v")
	for _, c := range []struct {
		method, target string
		headers        []string
	}{
		{http.MethodPut, "/", nil},
		{http.MethodGet, "/?acl", nil},
		{http.MethodGet, "/", []string{"Range", "bytes=0-0"}},
		{http.MethodPut, "/bucket", nil},
		{http.MethodHead, "/bucket", nil},
		{http.MethodGet, "/bucket", nil},
		{http.MethodGet, "/bucket?list-type=2&delimiter=-", nil},
		{http.MethodGet, "/bucket?uploads", nil},
		{http.MethodGet, "/bucket/k?uploadId=00000000000000000000000000000000", nil},
		{http.MethodGet, "/bucket/k?partNumber=1", nil},
		{http.MethodPost, "/bucket?delete", nil},
		{http.MethodGet, "/bucket/k?acl", nil},
		{http.MethodGet, "/bucket/k?versionId=1", nil},
		{http.MethodPut, "/bucket/k?tagging", nil},
		{http.MethodDelete, "/bucket/k?tagging", nil},
		{http.MethodGet, "/bucket/k", []string{"Range", "bytes=0-0,1-1"}},
		{http.MethodGet, "/bucket/k", []string{"Range", "lines=0-0"}},
		{http.MethodPut, "/bucket/k", []string{"Range", "bytes=0-0"}},
		{http.MethodHead, "/bucket/k", []string{"Range", "bytes=0-0"}},
		{http.MethodHead, "/bucket/k", []string{"If-Match", "*"}},
		{http.MethodDelete, "/bucket/k", []string{"If-Match", "*"}},
		{http.MethodGet, "/bucket/k", []string{"If-None-Match", "*"}},
		{http.MethodPut, "/bucket/k?partNumber=1&uploadId=00000000000000000000000000000000",
			[]string{"X-Amz-Copy-Source", "bucket/other"}},
		{http.MethodPut, "/bucket/k", []string{"X-Amz-Trailer", "x-amz-checksum-crc32"}},
		{http.MethodPut, "/bucket/k", []string{"Content-Encoding", "aws-chunked"}},
		{http.MethodPut, "/bucket/k", []string{"X-Amz-Copy-Source", "bucket/other"}},
		{http.MethodPut, "/bucket/k", []string{"X-Amz-Meta-Owner", "a"}},
		{http.MethodPut, "/bucket/k", []string{"X-Amz-Server-Side-Encryption", "AES256"}},
		{http.MethodPut, "/bucket/k", []string{"Content-Encoding", "gzip"}},
		{http.MethodPut, "/bucket/k", []string{"If-None-Match", "*"}},
	} {
		w := f.do(c.method, c.target, "", c.headers...)
		if w.Code != http.StatusNotImplemented {
			t.Errorf("%s %s %v: %d %s", c.method, c.target, c.headers, w.Code, w.Body)
		}
	}
	if string(f.bucket.objects["k"]) != "v" || f.bucket.puts != 0 {
		t.Fatal("an unsupported request changed the bucket")
	}
}

func TestNamesThatWouldLeaveTheDirectoryAreRefused(t *testing.T) {
	f := newFixture(t)
	for _, target := range []string{"/../k", "/..%2F..%2Fetc/k", "/a..b/k", "/Bad/k", "/x/k"} {
		w := f.do(http.MethodPut, target, "v")
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
	// A virtual-hosted request would be read as another bucket and key.
	r := httptest.NewRequest(http.MethodPut, "http://bucket.localhost:9000/k/x", nil)
	empty := sha256.Sum256(nil)
	sign(r, hex.EncodeToString(empty[:]))
	w := httptest.NewRecorder()
	f.gateway.ServeHTTP(w, r)
	f.expect(w, http.StatusBadRequest, "path-style")
}

func TestListPagesAndPrefix(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"a/1", "a/2", "a/3 x", "b"} {
		f.bucket.objects[name] = []byte("v")
	}
	first := f.do(http.MethodGet, "/bucket?list-type=2&prefix=a%2F&max-keys=2", "")
	f.expect(first, http.StatusOK, "<IsTruncated>true</IsTruncated>")
	f.expect(first, http.StatusOK, "<Key>a/2</Key>")
	token := strings.Split(strings.Split(first.Body.String(), "<NextContinuationToken>")[1], "<")[0]
	second := f.do(http.MethodGet, "/bucket?list-type=2&prefix=a%2F&max-keys=2&encoding-type=url&continuation-token="+url.QueryEscape(token), "")
	f.expect(second, http.StatusOK, "<Key>a/3%20x</Key>")
	f.expect(second, http.StatusOK, "<KeyCount>1</KeyCount>")
	f.expect(second, http.StatusOK, "<IsTruncated>false</IsTruncated>")
}

func TestStoreErrorsAreServerErrorsWithoutDetail(t *testing.T) {
	f := newFixture(t)
	f.bucket.objects["unavailable"] = []byte("v")
	w := f.do(http.MethodGet, "/bucket/unavailable", "")
	f.expect(w, http.StatusServiceUnavailable, "ServiceUnavailable")
	if strings.Contains(w.Body.String(), "tenantobjects") {
		t.Fatal(w.Body)
	}
}

type noNodes struct{}

func (noNodes) NodeKey(context.Context, [32]byte) ([32]byte, error) {
	return [32]byte{}, errors.New("no node")
}

// With the real store, a body that does not match is refused before the store
// writes anything or asks a node: its index is written first thing once the
// whole body has been read.
func TestABodyThatDoesNotMatchNeverReachesTheIndex(t *testing.T) {
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nodes []tenantobjects.NodeAddress
	for account := range byte(tenantobjects.Replicas) {
		nodes = append(nodes, tenantobjects.NodeAddress{Account: [32]byte{account + 1}, HostPort: "127.0.0.1:1"})
	}
	directory := t.TempDir()
	gateway, err := New(Config{
		Credentials: testCredentials, Directory: directory, Root: root, Nodes: nodes,
		Open: func(index string) (Bucket, error) {
			return tenantobjects.Open(tenantobjects.Config{IndexPath: index, Root: root, Key: key, Keys: noNodes{}})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, gateway: gateway, directory: directory}
	index := filepath.Join(directory, "bucket.json")
	untouched := func() {
		t.Helper()
		if left, err := os.ReadDir(directory); err != nil || len(left) != 0 {
			t.Fatalf("the refused body left %v (%v)", left, err)
		}
	}

	r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:9000/bucket/k", strings.NewReader("tampered"))
	sum := sha256.Sum256([]byte("original"))
	sign(r, hex.EncodeToString(sum[:]))
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, r)
	f.expect(w, http.StatusBadRequest, "BadDigest")
	untouched()
	f.expect(f.do(http.MethodPut, "/bucket/k", "hello", "X-Amz-Checksum-Crc32", "AAAAAA=="),
		http.StatusBadRequest, "BadDigest")
	untouched()

	zero := "0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n"
	f.expect(f.chunked("/bucket/k", "5\r\nhello\r\n"+zero, 5), http.StatusBadRequest, "BadDigest")
	untouched()

	// The same store does go to the nodes, and writes its index, for a body
	// that matches.
	f.expect(f.do(http.MethodPut, "/bucket/k", "hello"), http.StatusServiceUnavailable, "ServiceUnavailable")
	if _, err := os.Stat(index); err != nil {
		t.Fatal(err)
	}
}

// page reads one answer to ListObjectsV2: its entries, keys and common
// prefixes, and the token of the next page.
func (f *fixture) page(query string) (keys, prefixes []string, token string) {
	f.t.Helper()
	w := f.do(http.MethodGet, "/bucket?list-type=2"+query, "")
	f.expect(w, http.StatusOK, "ListBucketResult")
	var result listResult
	if err := xml.Unmarshal(w.Body.Bytes(), &result); err != nil {
		f.t.Fatal(err)
	}
	for _, object := range result.Contents {
		keys = append(keys, object.Key)
	}
	for _, common := range result.CommonPrefixes {
		prefixes = append(prefixes, common.Prefix)
	}
	if result.KeyCount != len(keys)+len(prefixes) || result.IsTruncated != (result.NextContinuationToken != "") {
		f.t.Fatalf("%s", w.Body)
	}
	return keys, prefixes, result.NextContinuationToken
}

func TestListWithADelimiter(t *testing.T) {
	f := newFixture(t)
	names := []string{"a", "a-", "a/", "a/1", "a/2", "a/b/3", "a0", "b/1", "b/2", "b/3", "c", "d//e"}
	for _, name := range names {
		f.bucket.objects[name] = []byte("v")
	}
	for _, c := range []struct {
		prefix         string
		keys, prefixes []string
	}{
		{"", []string{"a", "a-", "a0", "c"}, []string{"a/", "b/", "d/"}},
		{"a/", []string{"a/", "a/1", "a/2"}, []string{"a/b/"}},
		{"a", []string{"a", "a-", "a0"}, []string{"a/"}},
		{"d/", nil, []string{"d//"}},
		{"nothing/", nil, nil},
	} {
		// Whatever the page size, every entry comes once, in order, and a
		// common prefix is never repeated on a later page.
		for limit := 1; limit <= len(names)+1; limit++ {
			var keys, prefixes, entries []string
			token := ""
			for pages := 0; ; pages++ {
				k, p, next := f.page(fmt.Sprintf("&delimiter=%%2F&prefix=%s&max-keys=%d&continuation-token=%s",
					url.QueryEscape(c.prefix), limit, token))
				if len(k)+len(p) > limit || (next != "" && len(k)+len(p) != limit) || pages > len(names) {
					t.Fatalf("prefix %q limit %d: page %v %v, next %q", c.prefix, limit, k, p, next)
				}
				onPage := slices.Concat(k, p)
				slices.Sort(onPage)
				keys, prefixes, entries = append(keys, k...), append(prefixes, p...), append(entries, onPage...)
				if token = next; token == "" {
					break
				}
			}
			if !slices.Equal(keys, c.keys) || !slices.Equal(prefixes, c.prefixes) || !slices.IsSorted(entries) {
				t.Errorf("prefix %q limit %d: keys %q, prefixes %q", c.prefix, limit, keys, prefixes)
			}
		}
	}
	w := f.do(http.MethodGet, "/bucket?list-type=2&delimiter=%2F&prefix=a%2F&encoding-type=url", "")
	f.expect(w, http.StatusOK, "<Delimiter>/</Delimiter>")
	f.expect(w, http.StatusOK, "<CommonPrefixes><Prefix>a/b/</Prefix></CommonPrefixes>")
}

func TestListBuckets(t *testing.T) {
	f := newFixture(t)
	f.expect(f.do(http.MethodGet, "/", ""), http.StatusOK, "ListAllMyBucketsResult")
	for _, name := range []string{"zeta.json", "alpha.json", "alpha.json.lock", "Not.json", "notes.txt", "a..b.json"} {
		if err := os.WriteFile(filepath.Join(f.directory, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(f.directory, "folder.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.create("/beta/k") // an unfinished upload makes no bucket
	w := f.do(http.MethodGet, "/?x-id=ListBuckets", "")
	var result struct {
		Names []string `xml:"Buckets>Bucket>Name"`
	}
	if err := xml.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.Names, []string{"alpha", "zeta"}) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestContentMD5IsChecked(t *testing.T) {
	f := newFixture(t)
	sum := md5.Sum([]byte("hello"))
	stated := base64.StdEncoding.EncodeToString(sum[:])
	f.expect(f.do(http.MethodPut, "/bucket/k", "hello", "Content-MD5", stated), http.StatusOK, "")
	f.expect(f.do(http.MethodPut, "/bucket/bad", "hell0", "Content-MD5", stated), http.StatusBadRequest, "BadDigest")
	f.expect(f.do(http.MethodPut, "/bucket/bad", "hello", "Content-MD5", "AAAA"), http.StatusBadRequest, "malformed")
	if _, stored := f.bucket.objects["bad"]; stored {
		t.Fatal("a refused body was stored")
	}
}
