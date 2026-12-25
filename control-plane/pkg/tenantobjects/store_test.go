package tenantobjects

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/internal/tenantsecrets"
)

// fakeNode is a storage node in memory, with faults to inject. The real node
// is tested against this client by tests/e2e/suites/95-object-storage.sh.
type fakeNode struct {
	storagev1.UnimplementedStorageNodeServiceServer

	mu       sync.Mutex
	blobs    map[Hash][]byte
	received bytes.Buffer
	clients  []ed25519.PublicKey

	refusePuts    bool
	refuseDeletes bool
	// silent answers no challenge, as a node that is stopped.
	silent bool
	// denies answers challenges as if the blob were gone, and still serves it.
	denies bool
	// unlisted refuses the tenant's storage key, as a node that does not know it.
	unlisted bool
	// certificate is what the node presents, wherever it listens.
	certificate tls.Certificate
	// onGet runs once, as the next download starts.
	onGet func()
	onPut func()
	// cutAfter ends a download as the node's time bound does, after that many
	// leaves. Zero: never.
	cutAfter int
	// damage flips a byte of every blob served.
	damage bool
	// perWindow bounds the listings a window serves (the node's ten a minute, SG28b); zero: no bound.
	// inWindow counts the listings of the current window; resetWindow starts a new one.
	perWindow int
	inWindow  int

	// names is what a listing of named objects serves; disorder makes it
	// ignore the cursor.
	names    map[string]Hash
	disorder bool
	// pages, when set, is how many listings the node serves; asked is where
	// each one it served started.
	pages int
	asked []string

	address NodeAddress
	key     [32]byte
	server  *grpc.Server
}

func startNode(t *testing.T, account byte) *fakeNode {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := clientCertificate(private)
	if err != nil {
		t.Fatal(err)
	}
	node := &fakeNode{blobs: map[Hash][]byte{}, key: [32]byte(public), certificate: certificate}
	node.address.Account = [32]byte{account}
	node.serve(t)
	return node
}

// serve listens on a new port: a node that is started again has moved.
func (n *fakeNode) serve(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	node := n
	if node.server != nil {
		node.server.Stop()
	}
	node.address.HostPort = listener.Addr().String()
	node.server = grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{node.certificate},
		ClientAuth:       tls.RequireAnyClientCert,
		CurvePreferences: pki.CurvePreferences(),
		VerifyConnection: pki.RequireEd25519Leaf,
	})))
	storagev1.RegisterStorageNodeServiceServer(node.server, node)
	server := node.server
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
}

func (n *fakeNode) record(ctx context.Context, message proto.Message) {
	raw, _ := proto.Marshal(message)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.received.Write(raw)
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			key, _ := info.State.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			n.clients = append(n.clients, key)
		}
	}
}

func (n *fakeNode) PutBlob(stream storagev1.StorageNodeService_PutBlobServer) error {
	var header *storagev1.PutBlobHeader
	var data []byte
	for {
		message, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		n.record(stream.Context(), message)
		if h := message.GetHeader(); h != nil {
			header = h
			n.mu.Lock()
			refuse := n.refusePuts
			n.mu.Unlock()
			if refuse {
				return status.Error(codes.ResourceExhausted, "full")
			}
		}
		data = append(data, message.GetData()...)
	}
	if header == nil || uint64(len(data)) != header.SizeBytes || idOf(data) != Hash(header.BlobId) {
		return status.Error(codes.InvalidArgument, "bad upload")
	}
	n.mu.Lock()
	n.blobs[Hash(header.BlobId)] = data
	hook := n.onPut
	n.mu.Unlock()
	if hook != nil {
		hook()
	}
	return stream.SendAndClose(&storagev1.PutBlobResponse{BlobId: header.BlobId, SizeBytes: header.SizeBytes})
}

func split(data []byte) (leaves [][]byte, hashes []Hash) {
	for i := 0; i < len(data); i += LeafSize {
		leaf := data[i:min(len(data), i+LeafSize)]
		leaves = append(leaves, leaf)
		hashes = append(hashes, LeafHash(leaf))
	}
	return leaves, hashes
}

func idOf(data []byte) Hash {
	_, hashes := split(data)
	id, _ := root(hashes)
	return id
}

// held returns the blob as this node serves it, with the hashes of what was
// stored: a damaged node still knows what it should have.
func (n *fakeNode) held(ctx context.Context, id []byte, request proto.Message) ([][]byte, []Hash, error) {
	n.record(ctx, request)
	n.mu.Lock()
	defer n.mu.Unlock()
	data, ok := n.blobs[Hash(id)]
	if !ok {
		return nil, nil, status.Error(codes.NotFound, "no such blob")
	}
	_, hashes := split(data)
	if n.damage {
		data = bytes.Clone(data)
		data[len(data)-1] ^= 1
	}
	leaves, _ := split(data)
	return leaves, hashes, nil
}

func (n *fakeNode) GetBlob(request *storagev1.GetBlobRequest, stream storagev1.StorageNodeService_GetBlobServer) error {
	n.mu.Lock()
	hook := n.onGet
	n.onGet = nil
	n.mu.Unlock()
	if hook != nil {
		hook()
	}
	leaves, hashes, err := n.held(stream.Context(), request.BlobId, request)
	if err != nil {
		return err
	}
	header := &storagev1.GetBlobHeader{}
	for i, leaf := range leaves {
		header.SizeBytes += uint64(len(leaf))
		header.LeafHashes = append(header.LeafHashes, hashes[i][:])
	}
	if err := stream.Send(&storagev1.GetBlobResponse{Part: &storagev1.GetBlobResponse_Header{Header: header}}); err != nil {
		return err
	}
	for i, leaf := range leaves {
		if n.cutAfter > 0 && i == n.cutAfter {
			return status.Error(codes.DeadlineExceeded, "the download took too long")
		}
		if err := stream.Send(&storagev1.GetBlobResponse{Part: &storagev1.GetBlobResponse_Leaf{Leaf: leaf}}); err != nil {
			return err
		}
	}
	return nil
}

func (n *fakeNode) ChallengeBlob(ctx context.Context, request *storagev1.ChallengeBlobRequest) (*storagev1.ChallengeBlobResponse, error) {
	n.mu.Lock()
	silent, denies, unlisted := n.silent, n.denies, n.unlisted
	n.mu.Unlock()
	if unlisted {
		return nil, status.Error(codes.PermissionDenied, "no listed tenant key was presented")
	}
	if silent {
		return nil, status.Error(codes.Unavailable, "stopped")
	}
	if denies {
		return nil, status.Error(codes.NotFound, "no such blob")
	}
	leaves, hashes, err := n.held(ctx, request.BlobId, request)
	if err != nil {
		return nil, err
	}
	response := &storagev1.ChallengeBlobResponse{Leaf: leaves[request.LeafIndex]}
	for _, sibling := range inclusionPath(hashes, int(request.LeafIndex)) {
		response.Path = append(response.Path, sibling[:])
	}
	return response, nil
}

func inclusionPath(leaves []Hash, index int) []Hash {
	if len(leaves) <= 1 {
		return nil
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	if index < k {
		sibling, _ := root(leaves[k:])
		return append(inclusionPath(leaves[:k], index), sibling)
	}
	sibling, _ := root(leaves[:k])
	return append(inclusionPath(leaves[k:], index-k), sibling)
}

func (n *fakeNode) DeleteBlob(ctx context.Context, request *storagev1.DeleteBlobRequest) (*storagev1.DeleteBlobResponse, error) {
	n.mu.Lock()
	refuse := n.refuseDeletes
	n.mu.Unlock()
	if refuse {
		return nil, status.Error(codes.Unavailable, "not now")
	}
	n.record(ctx, request)
	n.mu.Lock()
	defer n.mu.Unlock()
	_, ok := n.blobs[Hash(request.BlobId)]
	delete(n.blobs, Hash(request.BlobId))
	return &storagev1.DeleteBlobResponse{Deleted: ok}, nil
}

func (n *fakeNode) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.blobs)
}

func (n *fakeNode) set(change func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	change()
}

type keys map[[32]byte][32]byte

func (k keys) NodeKey(_ context.Context, account [32]byte) ([32]byte, error) {
	key, ok := k[account]
	if !ok {
		return key, errors.New("not registered")
	}
	return key, nil
}

type fixture struct {
	store *Store
	nodes []*fakeNode
	keys  keys
	root  *tenantsecrets.Root
	key   ed25519.PublicKey
	dir   string
}

func newFixture(t *testing.T, count int) *fixture {
	t.Helper()
	f := &fixture{keys: keys{}, dir: t.TempDir()}
	for i := range count {
		node := startNode(t, byte(i+1))
		f.nodes = append(f.nodes, node)
		f.keys[node.address.Account] = node.key
	}
	var err error
	if f.root, err = tenantsecrets.GenerateRoot(); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.key = public
	f.store, err = Open(Config{IndexPath: filepath.Join(f.dir, "index.json"), Root: f.root, Key: private, Keys: f.keys})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) addresses() []NodeAddress {
	out := make([]NodeAddress, len(f.nodes))
	for i, node := range f.nodes {
		out[i] = node.address
	}
	return out
}

func (f *fixture) node(holder string) *fakeNode {
	for _, node := range f.nodes {
		if node.address.String() == holder {
			return node
		}
	}
	return nil
}

func (f *fixture) get(t *testing.T, name string) ([]byte, []NodeFailure, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	failed, err := f.store.Get(context.Background(), name, out)
	data, readErr := os.ReadFile(out)
	if err != nil && readErr == nil {
		t.Fatal("a failed get left an output file")
	}
	left, _ := os.ReadDir(filepath.Dir(out))
	if len(left) > 1 || (err != nil && len(left) > 0) {
		t.Fatalf("temporary files left behind: %v", left)
	}
	return data, failed, err
}

func TestPutGetRemove(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	plain := pattern(2*LeafSize + 100)
	result, err := f.store.Put(ctx, "reports/secret-name.pdf", bytes.NewReader(plain), f.addresses(), false)
	if err != nil || len(result.Holders) != 3 || len(result.Failures) != 0 {
		t.Fatalf("put: %+v, %v", result, err)
	}
	objects, err := f.store.List()
	if err != nil || len(objects) != 1 || objects[0].Size != uint64(len(plain)) {
		t.Fatalf("list: %+v, %v", objects, err)
	}
	back, _, err := f.get(t, "reports/secret-name.pdf")
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatalf("get: %v", err)
	}

	loaded, err := loadIndex(filepath.Join(f.dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	wrapped := loaded.Objects["reports/secret-name.pdf"].WrappedKey
	for _, node := range f.nodes {
		sent := node.received.Bytes()
		for what, secret := range map[string][]byte{
			"the plaintext": plain[:64], "the name": []byte("secret-name"), "the wrapped key": wrapped[:64],
		} {
			if bytes.Contains(sent, secret) {
				t.Errorf("a node received %s", what)
			}
		}
		for _, client := range node.clients {
			if !client.Equal(f.key) {
				t.Error("a node saw another client key than the storage key")
			}
		}
	}

	failed, err := f.store.Remove(ctx, "reports/secret-name.pdf")
	if err != nil || len(failed) != 0 {
		t.Fatalf("remove: %v, %v", failed, err)
	}
	for _, node := range f.nodes {
		if node.count() != 0 {
			t.Error("a node still holds the blob")
		}
	}
	// Erasure: the only copy of the wrapped key is gone with the entry.
	raw, _ := os.ReadFile(filepath.Join(f.dir, "index.json"))
	if strings.Contains(string(raw), "secret-name") || strings.Contains(string(raw), "wrapped_key") {
		t.Error("the index still holds the entry")
	}
	if _, _, err := f.get(t, "reports/secret-name.pdf"); !errors.Is(err, ErrNoSuchObject) {
		t.Fatalf("get after remove: %v", err)
	}
}

func TestEqualPlaintextsGiveUnrelatedBlobs(t *testing.T) {
	f := newFixture(t, 3)
	for _, name := range []string{"a", "b"} {
		if _, err := f.store.Put(context.Background(), name, strings.NewReader("same"), f.addresses(), false); err != nil {
			t.Fatal(err)
		}
	}
	if f.nodes[0].count() != 2 {
		t.Fatal("equal plaintexts share a blob")
	}
}

func TestPutQuorum(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 3)
	f.nodes[0].set(func() { f.nodes[0].refusePuts = true })
	result, err := f.store.Put(ctx, "two", strings.NewReader("x"), f.addresses(), false)
	if err != nil || len(result.Holders) != 2 || len(result.Failures) != 1 {
		t.Fatalf("two of three: %+v, %v", result, err)
	}

	f.nodes[1].server.Stop()
	if _, err := f.store.Put(ctx, "one", strings.NewReader("y"), f.addresses(), false); !errors.Is(err, ErrQuorum) {
		t.Fatalf("one of three: %v", err)
	}
	if f.nodes[2].count() != 1 {
		t.Fatalf("the failed put left its copy: %d blobs", f.nodes[2].count())
	}
	objects, _ := f.store.List()
	if len(objects) != 1 || objects[0].Name != "two" {
		t.Fatalf("index after a failed put: %+v", objects)
	}
}

func TestPutUsesAnotherNodeWhenOneFails(t *testing.T) {
	f := newFixture(t, 4)
	f.nodes[0].set(func() { f.nodes[0].refusePuts = true })
	result, err := f.store.Put(context.Background(), "n", strings.NewReader("x"), f.addresses(), false)
	if err != nil || len(result.Holders) != 3 {
		t.Fatalf("%+v, %v", result, err)
	}
}

func TestPutNeedsThreeAccounts(t *testing.T) {
	f := newFixture(t, 3)
	addresses := f.addresses()
	addresses[2].Account = addresses[1].Account
	if _, err := f.store.Put(context.Background(), "n", strings.NewReader("x"), addresses, false); !errors.Is(err, ErrNodes) {
		t.Fatalf("got %v", err)
	}
}

func TestPutKeepsAnExistingNameUnlessReplacing(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 3)
	if _, err := f.store.Put(ctx, "n", strings.NewReader("old"), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Put(ctx, "n", strings.NewReader("new"), f.addresses(), false); !errors.Is(err, ErrObjectExists) {
		t.Fatalf("got %v", err)
	}
	result, err := f.store.Put(ctx, "n", strings.NewReader("new"), f.addresses(), true)
	if err != nil || len(result.Stale) != 0 {
		t.Fatalf("replace: %+v, %v", result, err)
	}
	if back, _, err := f.get(t, "n"); err != nil || string(back) != "new" {
		t.Fatalf("%q, %v", back, err)
	}
	if f.nodes[0].count() != 1 {
		t.Fatal("the replaced blob was not deleted")
	}
}

func TestGetMovesPastABadHolderAndFailsLoudlyWithNone(t *testing.T) {
	f := newFixture(t, 3)
	plain := pattern(LeafSize + 5)
	result, err := f.store.Put(context.Background(), "n", bytes.NewReader(plain), f.addresses(), false)
	if err != nil {
		t.Fatal(err)
	}
	first, second, third := f.node(result.Holders[0]), f.node(result.Holders[1]), f.node(result.Holders[2])
	first.set(func() { first.damage = true })
	second.server.Stop()
	back, failed, err := f.get(t, "n")
	if err != nil || !bytes.Equal(back, plain) || len(failed) != 2 || !errors.Is(failed[0], ErrCorrupt) {
		t.Fatalf("%v, %v", failed, err)
	}
	third.set(func() { third.blobs = map[Hash][]byte{} })
	if _, _, err := f.get(t, "n"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestANodeWithAnotherKeyOrNotRegisteredIsRefused(t *testing.T) {
	f := newFixture(t, 3)
	f.keys[f.nodes[0].address.Account] = f.nodes[1].key
	delete(f.keys, f.nodes[2].address.Account)
	_, err := f.store.Put(context.Background(), "n", strings.NewReader("x"), f.addresses(), false)
	if !errors.Is(err, ErrQuorum) || !strings.Contains(err.Error(), "registered key") ||
		!strings.Contains(err.Error(), "not registered") {
		t.Fatalf("got %v", err)
	}
	if f.nodes[0].received.Len() != 0 || f.nodes[2].received.Len() != 0 {
		t.Fatal("a refused node was sent data")
	}
}

func TestGetFetchesTheRestOfACutDownloadLeafByLeaf(t *testing.T) {
	f := newFixture(t, 3)
	plain := pattern(2*LeafSize + 5)
	result, err := f.store.Put(context.Background(), "n", bytes.NewReader(plain), f.addresses(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, holder := range result.Holders {
		node := f.node(holder)
		node.set(func() { node.cutAfter = 1 })
	}
	back, failed, err := f.get(t, "n")
	if err != nil || !bytes.Equal(back, plain) || len(failed) != 0 {
		t.Fatalf("%v, %v", failed, err)
	}
	// A leaf fetched on its own is checked like a streamed one.
	for _, holder := range result.Holders {
		node := f.node(holder)
		node.set(func() { node.damage = true })
	}
	if _, _, err := f.get(t, "n"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestWhatCouldNotBeDeletedIsKeptAndPruned(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	result, err := f.store.Put(ctx, "n", strings.NewReader("first"), f.addresses(), false)
	if err != nil {
		t.Fatal(err)
	}
	down := f.node(result.Holders[0])
	down.set(func() { down.refuseDeletes = true })
	failed, err := f.store.Remove(ctx, "n")
	if err != nil || len(failed) != 1 {
		t.Fatalf("%v, %v", failed, err)
	}
	pruned, err := f.store.Prune(ctx)
	if err != nil || pruned.Cleared != 0 || len(pruned.Failures) != 1 {
		t.Fatalf("%+v, %v", pruned, err)
	}
	down.set(func() { down.refuseDeletes = false })
	pruned, err = f.store.Prune(ctx)
	if err != nil || pruned.Cleared != 1 || len(pruned.Failures) != 0 {
		t.Fatalf("%+v, %v", pruned, err)
	}
	if held := down.count(); held != 0 {
		t.Fatalf("%d blobs left", held)
	}
	// Nothing is left to ask for, and a stored object is never pruned.
	if _, err := f.store.Put(ctx, "kept", strings.NewReader("second"), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	pruned, err = f.store.Prune(ctx)
	if err != nil || pruned.Cleared != 0 || down.count() != 1 {
		t.Fatalf("%+v, %v", pruned, err)
	}
}

// forge rewrites the index on disk the way someone with access to the file
// could, without the secrets root.
func (f *fixture) forge(t *testing.T, change func(*index)) {
	t.Helper()
	loaded, err := loadIndex(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	change(&loaded)
	if err := loaded.save(f.store.indexPath); err != nil {
		t.Fatal(err)
	}
}

// forgeAuthentic changes the index and tags it as the root's holder could.
func (f *fixture) forgeAuthentic(t *testing.T, change func(*index)) {
	t.Helper()
	loaded, err := loadIndex(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	change(&loaded)
	if err := f.store.save(&loaded); err != nil {
		t.Fatal(err)
	}
}

func TestAnEntryTheRootDidNotWriteIsRefused(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	for _, name := range []string{"a", "b"} {
		if _, err := f.store.Put(ctx, name, strings.NewReader("content of "+name), f.addresses(), false); err != nil {
			t.Fatal(err)
		}
	}
	original, err := loadIndex(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*index){
		"another object under the name": func(i *index) { i.Objects["a"] = i.Objects["b"] },
		"another size":                  func(i *index) { e := i.Objects["a"]; e.Size++; i.Objects["a"] = e },
		"another blob":                  func(i *index) { e := i.Objects["a"]; e.Copies = i.Objects["b"].Copies; i.Objects["a"] = e },
		"no tag":                        func(i *index) { e := i.Objects["a"]; e.Tag = nil; i.Objects["a"] = e },
	} {
		// Even under a tag the root made for the whole index, the entry is
		// refused on its own.
		f.forgeAuthentic(t, change)
		if _, _, err := f.get(t, "a"); !errors.Is(err, ErrIndexEntry) {
			t.Errorf("%s: get: %v", what, err)
		}
		if _, err := f.store.List(); !errors.Is(err, ErrIndexEntry) {
			t.Errorf("%s: list: %v", what, err)
		}
		f.forgeAuthentic(t, func(i *index) { i.Objects["a"] = original.Objects["a"] })
	}
}

// Whatever the file says that the root did not write is refused before
// anything is read, asked for or deleted.
func TestAnIndexTheRootDidNotWriteIsRefused(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	for _, name := range []string{"a", "b"} {
		if _, err := f.store.Put(ctx, name, strings.NewReader("content of "+name), f.addresses(), false); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	held := func() (blobs int) {
		for _, node := range f.nodes {
			blobs += node.count()
		}
		return blobs
	}
	before := held()
	refused := func(what string) {
		t.Helper()
		checks := map[string]func() error{
			"list": func() error { _, err := f.store.List(); return err },
			"get":  func() error { _, _, err := f.get(t, "a"); return err },
			"put": func() error {
				_, err := f.store.Put(ctx, "c", strings.NewReader("x"), f.addresses(), false)
				return err
			},
			"rm":     func() error { _, err := f.store.Remove(ctx, "a"); return err },
			"prune":  func() error { _, err := f.store.Prune(ctx); return err },
			"repair": func() error { _, err := f.store.Repair(ctx, "a", f.addresses()); return err },
		}
		for command, run := range checks {
			if err := run(); !errors.Is(err, ErrIndex) {
				t.Errorf("%s: %s: %v", what, command, err)
			}
		}
		if held() != before {
			t.Fatalf("%s: a node was asked to store or delete", what)
		}
	}
	for what, change := range map[string]func(*index){
		"a leftover naming another blob": func(i *index) {
			i.setLeftover(i.Objects["b"].BlobID, i.Objects["b"].Holders)
			delete(i.Objects, "b")
		},
		"a removed entry":     func(i *index) { delete(i.Objects, "b") },
		"another holder":      func(i *index) { e := i.Objects["a"]; e.Holders = e.Holders[:1]; i.Objects["a"] = e },
		"another write count": func(i *index) { i.Sequence++ },
		"no tag":              func(i *index) { i.Tag = nil },
	} {
		f.forge(t, change)
		refused(what)
		if err := os.WriteFile(f.store.indexPath, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// An authentic index under another file name is another bucket's.
	path := f.store.indexPath
	f.store.indexPath = filepath.Join(f.dir, "other.json")
	if err := os.WriteFile(f.store.indexPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	refused("another file name")
	f.store.indexPath = path
	if _, err := f.store.List(); err != nil {
		t.Fatal(err)
	}
}

func TestSealAsksBeforeVouching(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	for _, name := range []string{"a", "b"} {
		if _, err := f.store.Put(ctx, name, strings.NewReader("content of "+name), f.addresses(), false); err != nil {
			t.Fatal(err)
		}
	}
	asked := 0
	accept := func(SealReport) bool { asked++; return true }
	// Nothing to do on an index the root already vouches for.
	if n, err := f.store.Seal(accept); err != nil || n != 2 || asked != 0 {
		t.Fatal(n, err, asked)
	}
	f.forge(t, func(i *index) { i.Sequence++ })
	if _, err := f.store.Seal(accept); !errors.Is(err, ErrIndex) || asked != 0 {
		t.Fatal("a changed index was offered for sealing", err, asked)
	}
	// An index written before tags: no index tag, and an entry without one.
	f.forge(t, func(i *index) {
		i.Tag = nil
		e := i.Objects["a"]
		e.Tag = nil
		i.Objects["a"] = e
		i.setLeftover(bytes.Repeat([]byte{7}, 32), []string{"somewhere"})
	})
	old, err := os.ReadFile(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, refuse := range []func(SealReport) bool{nil, func(SealReport) bool { return false }} {
		if _, err := f.store.Seal(refuse); !errors.Is(err, ErrNotSealed) {
			t.Fatal(err)
		}
	}
	if now, err := os.ReadFile(f.store.indexPath); err != nil || !bytes.Equal(now, old) {
		t.Fatal("a refused seal wrote", err)
	}
	var seen SealReport
	if n, err := f.store.Seal(func(report SealReport) bool { seen = report; return true }); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if len(seen.Objects) != 2 || seen.Objects[0].Name != "a" || len(seen.Objects[0].Holders) != 3 ||
		len(seen.Leftovers) != 1 || seen.Leftovers[0].Nodes[0] != "somewhere" {
		t.Fatalf("%+v", seen)
	}
	if back, _, err := f.get(t, "a"); err != nil || string(back) != "content of a" {
		t.Fatalf("%q, %v", back, err)
	}
}

func TestAuditSeesALossAndRepairUndoesIt(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 4)
	plain := pattern(3000)
	result, err := f.store.Put(ctx, "n", bytes.NewReader(plain), f.addresses(), false)
	if err != nil {
		t.Fatal(err)
	}
	lost, damaged := f.node(result.Holders[0]), f.node(result.Holders[1])
	lost.set(func() { lost.blobs = map[Hash][]byte{}; lost.refusePuts = true })
	damaged.set(func() { damaged.damage = true })

	audit, err := f.store.Audit(ctx, "n")
	if err != nil || len(audit) != 3 {
		t.Fatalf("%+v, %v", audit, err)
	}
	if audit[0].Err == nil || !errors.Is(audit[1].Err, ErrCorrupt) || audit[2].Err != nil {
		t.Fatalf("audit: %+v", audit)
	}

	// The lost node refuses its copy back, so the fourth node takes one.
	repaired, err := f.store.Repair(ctx, "n", f.addresses())
	if err != nil || len(repaired.Good) != Replicas || len(repaired.Failures) == 0 {
		t.Fatalf("repair: %+v, %v", repaired, err)
	}
	damaged.set(func() { damaged.damage = false })
	objects, _ := f.store.List()
	for _, holder := range result.Holders {
		if !strings.Contains(strings.Join(objects[0].Holders, " "), holder) {
			t.Fatal("repair forgot a holder that may still have the blob")
		}
	}
	if back, _, err := f.get(t, "n"); err != nil || !bytes.Equal(back, plain) {
		t.Fatal(err)
	}
}

func TestAHeldIndexLockRefusesAWriter(t *testing.T) {
	f := newFixture(t, 3)
	unlock, err := lockIndex(filepath.Join(f.dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := f.store.Put(context.Background(), "n", strings.NewReader("x"), f.addresses(), false); !errors.Is(err, ErrLocked) {
		t.Fatalf("got %v", err)
	}
}

func TestADamagedIndexIsNotOverwritten(t *testing.T) {
	f := newFixture(t, 3)
	path := filepath.Join(f.dir, "index.json")
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Put(context.Background(), "n", strings.NewReader("x"), f.addresses(), false); err == nil {
		t.Fatal("a put over a damaged index succeeded")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "{broken" {
		t.Fatal("the damaged index was replaced")
	}
}

func TestParseNodeAddress(t *testing.T) {
	account := strings.Repeat("ab", 32)
	address, err := ParseNodeAddress(account + "@node.example:50060")
	if err != nil || address.HostPort != "node.example:50060" || address.String() != account+"@node.example:50060" {
		t.Fatalf("%+v, %v", address, err)
	}
	for _, bad := range []string{"", "node:1", "abcd@node:1", account + "@node", account + "@:5", account + "@node:0", account + "@node:70000"} {
		if _, err := ParseNodeAddress(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// failingSource gives all of data and then reports err, as a body that does
// not match its digest does: only its end tells. With last, the error comes
// with the final bytes instead of after them.
type failingSource struct {
	data []byte
	err  error
	last bool
}

func (s *failingSource) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, s.err
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	if s.last && len(s.data) == 0 {
		return n, s.err
	}
	return n, nil
}

// A source that fails at its end leaves the index, the nodes and the directory
// as they were: nothing is committed before the whole source has been read.
func TestPutOfASourceThatFailsAtItsEndChangesNothing(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	if _, err := f.store.Put(ctx, "kept", bytes.NewReader([]byte("first")), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	state := func() (index []byte, files []string, blobs int) {
		index, err := os.ReadFile(filepath.Join(f.dir, "index.json"))
		if err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			files = append(files, entry.Name())
		}
		for _, node := range f.nodes {
			blobs += node.count()
		}
		return index, files, blobs
	}
	index, files, blobs := state()
	broken := errors.New("the body does not match its digest")
	// Sizes around a chunk, where the end of a chunk and of the source meet.
	for _, size := range []int{0, 1, plainChunk - 1, plainChunk, plainChunk + 1, 2 * plainChunk} {
		for _, last := range []bool{false, true} {
			if last && size == 0 {
				continue
			}
			for _, name := range []string{"kept", "new"} {
				_, err := f.store.Put(ctx, name, &failingSource{pattern(size), broken, last}, f.addresses(), true)
				if !errors.Is(err, broken) {
					t.Fatalf("%d bytes, with the last %v: %v", size, last, err)
				}
				after, filesAfter, blobsAfter := state()
				if !bytes.Equal(after, index) || !slices.Equal(filesAfter, files) || blobsAfter != blobs {
					t.Fatalf("%d bytes, with the last %v: the put changed something: %v", size, last, filesAfter)
				}
			}
		}
	}
}

func TestReadNamedBlobReturnsTheStoredBytesAsTheyAre(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	plain := pattern(2*LeafSize + 100)
	if _, err := f.store.Put(ctx, "raw/object", bytes.NewReader(plain), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	// Each node holds its own copy under its own blob id: read each one from that node.
	for k, node := range f.nodes {
		node.mu.Lock()
		var id Hash
		var stored []byte
		for key, data := range node.blobs {
			id, stored = key, data
		}
		node.mu.Unlock()
		var got bytes.Buffer
		if err := f.store.ReadNamedBlob(ctx, f.addresses()[k], id[:], uint64(len(stored)), uint64(len(stored)), &got); err != nil {
			t.Fatalf("node %d: %v", k, err)
		}
		if !bytes.Equal(got.Bytes(), stored) {
			t.Fatalf("node %d: the raw read is not the stored bytes (%d vs %d)", k, got.Len(), len(stored))
		}
	}
}

func TestReadNamedBlobRefusesAnObjectOverTheLimitBeforeAnyRead(t *testing.T) {
	f := newFixture(t, 3)
	var got bytes.Buffer
	err := f.store.ReadNamedBlob(context.Background(), f.addresses()[0], make([]byte, 32), 11, 10, &got)
	if !errors.Is(err, ErrNamedTooLarge) || got.Len() != 0 {
		t.Fatalf("over the limit: %v, %d bytes written", err, got.Len())
	}
}
