package queuenode

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
)

type fakeLeases map[uint64][32]byte

func (f fakeLeases) Consumer(id uint64) ([32]byte, bool) {
	c, ok := f[id]
	return c, ok
}

type fixture struct {
	node     *Node
	url      string
	genesis  [32]byte
	provider [32]byte
	caller   ed25519.PrivateKey
	account  [32]byte
	producer *compositesig.PrivateKey
	queueID  []byte
	now      time.Time
	store    *queuestore.Store
	replay   string
	leases   fakeLeases
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Unix(1_800_000_000, 0)}
	f.genesis = [32]byte{1, 2, 3}
	f.provider = [32]byte{9, 9}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.caller = priv
	copy(f.account[:], priv.Public().(ed25519.PublicKey))
	f.producer, err = compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f.queueID = []byte("orders")
	st, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: t.TempDir(),
		Now:         func() time.Time { return f.now },
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	f.store = st
	f.leases = fakeLeases{7: f.account}
	f.replay = t.TempDir()
	f.start(t)
	return f
}

// start (re)creates the node over the same store and replay directory, as a
// restart would.
func (f *fixture) start(t *testing.T) {
	t.Helper()
	n, err := New(Config{
		Enabled: true, ListenAddr: "127.0.0.1:0", Store: f.store, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, Now: func() time.Time { return f.now },
		ReplayDir: f.replay,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	f.node = n
	f.url = "http://" + n.Addr()
}

// sign builds the signed headers for one request and posts it.
func (f *fixture) post(t *testing.T, route, method string, body []byte, signer ed25519.PrivateKey, lease uint64) *http.Response {
	t.Helper()
	nonce := [callerauth.NonceLen]byte{byte(lease), 1}
	req, err := callerauth.Sign(signer, f.genesis, f.provider, method, lease, nonce, uint64(f.now.Add(time.Minute).Unix()), body)
	if err != nil {
		t.Fatal(err)
	}
	return f.send(t, route, req, body)
}

func (f *fixture) send(t *testing.T, route string, req callerauth.Request, body []byte) *http.Response {
	t.Helper()
	hr, err := http.NewRequest(http.MethodPost, f.url+route, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	hr.Header.Set("X-OI-Method", req.Method)
	hr.Header.Set("X-OI-Account", hex.EncodeToString(req.Account[:]))
	hr.Header.Set("X-OI-Provider", hex.EncodeToString(req.Provider[:]))
	hr.Header.Set("X-OI-Nonce", hex.EncodeToString(req.Nonce[:]))
	hr.Header.Set("X-OI-Body-Hash", hex.EncodeToString(req.BodyHash[:]))
	hr.Header.Set("X-OI-Lease-ID", fmt.Sprint(req.LeaseID))
	hr.Header.Set("X-OI-Expires-At", fmt.Sprint(req.ExpiresAt))
	hr.Header.Set("X-OI-Signature", hex.EncodeToString(req.Signature))
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func (f *fixture) appendBody(t *testing.T, seq uint64, prev [32]byte, ct []byte) ([]byte, queueentry.Entry, []byte) {
	t.Helper()
	ctHash := sha256.Sum256(ct)
	e := queueentry.Entry{
		QueueID: f.queueID, ProducerKey: f.producer.ShortID(), Sequence: seq,
		PrevEntryHash: prev, Group: []byte("g"), PayloadHash: [32]byte{5},
		CiphertextHash: ctHash, Deadline: 1000,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := f.producer.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(appendBody{
		QueueID: e.QueueID, ProducerKey: e.ProducerKey, Sequence: seq, PrevEntryHash: prev,
		Group: e.Group, PayloadHash: e.PayloadHash, CiphertextHash: ctHash, Deadline: e.Deadline,
		CompositePublic: f.producer.PublicKey(), ProducerSignature: sig, Ciphertext: ct,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b, e, sig
}

func status(t *testing.T, r *http.Response) int {
	t.Helper()
	io.Copy(io.Discard, r.Body)
	return r.StatusCode
}

func TestDisabledNodeNeverBinds(t *testing.T) { // E6
	if _, err := New(Config{Enabled: false, ListenAddr: "127.0.0.1:0"}); err != ErrDisabled {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

func TestNonLoopbackAddressRefused(t *testing.T) {
	f := newFixture(t)
	_, err := New(Config{Enabled: true, ListenAddr: "0.0.0.0:0", Store: f.node.cfg.Store, Leases: fakeLeases{}})
	if err != ErrNotLoopback {
		t.Fatalf("want ErrNotLoopback, got %v", err)
	}
}

func TestHappyPathAppendReceiveAck(t *testing.T) {
	f := newFixture(t)
	body, e, _ := f.appendBody(t, 1, [32]byte{}, []byte("ciphertext-1"))
	if c := status(t, f.post(t, "/queue/append", MethodAppend, body, f.caller, 0)); c != http.StatusOK {
		t.Fatalf("append status %d", c)
	}
	rb, _ := json.Marshal(receiveBody{QueueID: f.queueID, ProducerKey: e.ProducerKey, VisibilityBlocks: 10, MaxReceives: 3})
	resp := f.post(t, "/queue/receive", MethodReceive, rb, f.caller, 7)
	if c := status(t, resp); c != http.StatusOK {
		t.Fatalf("receive status %d", c)
	}
	ab, _ := json.Marshal(ackBody{QueueID: f.queueID, ProducerKey: e.ProducerKey, Sequence: 1})
	if c := status(t, f.post(t, "/queue/ack", MethodAck, ab, f.caller, 7)); c != http.StatusOK {
		t.Fatalf("ack status %d", c)
	}
}

func TestE1ForgedEd25519SignatureRefused(t *testing.T) {
	f := newFixture(t)
	body, _, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	// Signed by a key that is not the account in the request header.
	req, err := callerauth.Sign(other, f.genesis, f.provider, MethodAppend, 0, [16]byte{1}, uint64(f.now.Add(time.Minute).Unix()), body)
	if err != nil {
		t.Fatal(err)
	}
	req.Account = f.account
	if c := status(t, f.send(t, "/queue/append", req, body)); c != http.StatusForbidden {
		t.Fatalf("forged signature: want 403, got %d", c)
	}
}

func TestE2MissingCompositeComponentRefused(t *testing.T) {
	f := newFixture(t)
	ct := []byte("ct")
	ctHash := sha256.Sum256(ct)
	e := queueentry.Entry{QueueID: f.queueID, ProducerKey: f.producer.ShortID(), Sequence: 1,
		Group: []byte("g"), CiphertextHash: ctHash, Deadline: 1000}
	core, _ := queueentry.CoreBytes(e)
	sig, _ := f.producer.Sign("openinfra-queue-entry-v1", core)
	// Keep only the Ed25519 half: the ML-DSA component is missing.
	b, _ := json.Marshal(appendBody{QueueID: e.QueueID, ProducerKey: e.ProducerKey, Sequence: 1, Group: e.Group,
		CiphertextHash: ctHash, Deadline: 1000, CompositePublic: f.producer.PublicKey(),
		ProducerSignature: sig[:64], Ciphertext: ct})
	if c := status(t, f.post(t, "/queue/append", MethodAppend, b, f.caller, 0)); c != http.StatusForbidden {
		t.Fatalf("missing component: want 403, got %d", c)
	}
}

func TestE3PublicKeyNotMatchingProducerRefused(t *testing.T) {
	f := newFixture(t)
	body, _, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	var b appendBody
	_ = json.Unmarshal(body, &b)
	other, _ := compositesig.GenerateKey(compositesig.Composite65)
	b.CompositePublic = other.PublicKey()
	mutated, _ := json.Marshal(b)
	if c := status(t, f.post(t, "/queue/append", MethodAppend, mutated, f.caller, 0)); c != http.StatusForbidden {
		t.Fatalf("wrong public key: want 403, got %d", c)
	}
}

func TestE4NonConsumerReceiveRefused(t *testing.T) {
	f := newFixture(t)
	body, e, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	f.post(t, "/queue/append", MethodAppend, body, f.caller, 0)
	// Lease 7 belongs to f.account; a different, validly signed caller is refused.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	rb, _ := json.Marshal(receiveBody{QueueID: f.queueID, ProducerKey: e.ProducerKey, VisibilityBlocks: 10, MaxReceives: 3})
	if c := status(t, f.post(t, "/queue/receive", MethodReceive, rb, stranger, 7)); c != http.StatusForbidden {
		t.Fatalf("non-consumer receive: want 403, got %d", c)
	}
}

func TestE5RequestSignedForAnotherMethodRefused(t *testing.T) {
	f := newFixture(t)
	body, _, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	// Signed for Ack, presented to the Append route.
	req, _ := callerauth.Sign(f.caller, f.genesis, f.provider, MethodAck, 0, [16]byte{2}, uint64(f.now.Add(time.Minute).Unix()), body)
	if c := status(t, f.send(t, "/queue/append", req, body)); c != http.StatusForbidden {
		t.Fatalf("replay across methods: want 403, got %d", c)
	}
	// Signed for Append but the method header rewritten to Ack: the signature no longer verifies.
	req2, _ := callerauth.Sign(f.caller, f.genesis, f.provider, MethodAppend, 0, [16]byte{3}, uint64(f.now.Add(time.Minute).Unix()), body)
	req2.Method = MethodAck
	if c := status(t, f.send(t, "/queue/ack", req2, body)); c != http.StatusForbidden {
		t.Fatalf("rewritten method: want 403, got %d", c)
	}
}

func TestExpiredRequestRefused(t *testing.T) {
	f := newFixture(t)
	body, _, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	req, _ := callerauth.Sign(f.caller, f.genesis, f.provider, MethodAppend, 0, [16]byte{4}, uint64(f.now.Unix()), body)
	if c := status(t, f.send(t, "/queue/append", req, body)); c != http.StatusForbidden {
		t.Fatalf("expired: want 403, got %d", c)
	}
}

func TestReplayedReceiveRefused(t *testing.T) {
	f := newFixture(t)
	body, e, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	f.post(t, "/queue/append", MethodAppend, body, f.caller, 0)
	rb, _ := json.Marshal(receiveBody{QueueID: f.queueID, ProducerKey: e.ProducerKey, VisibilityBlocks: 10, MaxReceives: 3})
	req, _ := callerauth.Sign(f.caller, f.genesis, f.provider, MethodReceive, 7, [16]byte{9}, uint64(f.now.Add(time.Minute).Unix()), rb)
	if c := status(t, f.send(t, "/queue/receive", req, rb)); c != http.StatusOK {
		t.Fatalf("first receive: want 200, got %d", c)
	}
	if c := status(t, f.send(t, "/queue/receive", req, rb)); c != http.StatusForbidden {
		t.Fatalf("replayed receive: want 403, got %d", c)
	}
}

func TestReplayRefusedAfterRestart(t *testing.T) {
	f := newFixture(t)
	body, e, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	f.post(t, "/queue/append", MethodAppend, body, f.caller, 0)
	rb, _ := json.Marshal(receiveBody{QueueID: f.queueID, ProducerKey: e.ProducerKey, VisibilityBlocks: 10, MaxReceives: 3})
	rr, _ := callerauth.Sign(f.caller, f.genesis, f.provider, MethodReceive, 7, [16]byte{6}, uint64(f.now.Add(time.Minute).Unix()), rb)
	if c := status(t, f.send(t, "/queue/receive", rr, rb)); c != http.StatusOK {
		t.Fatalf("receive before ack: want 200, got %d", c)
	}
	ab, _ := json.Marshal(ackBody{QueueID: f.queueID, ProducerKey: e.ProducerKey, Sequence: 1})
	req, _ := callerauth.Sign(f.caller, f.genesis, f.provider, MethodAck, 7, [16]byte{8}, uint64(f.now.Add(time.Minute).Unix()), ab)
	if c := status(t, f.send(t, "/queue/ack", req, ab)); c != http.StatusOK {
		t.Fatalf("first ack: want 200, got %d", c)
	}
	// Restart: stop the node, start a new one over the same replay directory.
	if err := f.node.Close(); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	if c := status(t, f.send(t, "/queue/ack", req, ab)); c != http.StatusForbidden {
		t.Fatalf("replayed ack after restart: want 403, got %d", c)
	}
}

func TestReplayCacheDropsExpiredEntries(t *testing.T) {
	f := newFixture(t)
	body, e, _ := f.appendBody(t, 1, [32]byte{}, []byte("ct"))
	f.post(t, "/queue/append", MethodAppend, body, f.caller, 0)
	rb, _ := json.Marshal(receiveBody{QueueID: f.queueID, ProducerKey: e.ProducerKey, VisibilityBlocks: 10, MaxReceives: 3})
	req, _ := callerauth.Sign(f.caller, f.genesis, f.provider, MethodReceive, 7, [16]byte{7}, uint64(f.now.Add(time.Minute).Unix()), rb)
	if c := status(t, f.send(t, "/queue/receive", req, rb)); c != http.StatusOK {
		t.Fatalf("receive: want 200, got %d", c)
	}
	// Past the request's expiry the key is no longer needed; it is pruned on load.
	if err := f.node.Close(); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Minute)
	f.start(t)
	if n := len(f.node.replay.seen); n != 0 {
		t.Fatalf("expired replay entries kept after restart: %d", n)
	}
}

func TestTornTailToleratedOnStart(t *testing.T) {
	dir := t.TempDir()
	// One complete record, then a partial line with no newline (crash mid-write).
	log := "aa 2000\nbb 20"
	if err := os.WriteFile(filepath.Join(dir, "replay.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := openReplayCache(dir, 1000)
	if err != nil {
		t.Fatalf("start with torn tail: %v", err)
	}
	defer c.close()
	if len(c.seen) != 1 || c.seen["aa"] != 2000 {
		t.Fatalf("want only the complete record, got %v", c.seen)
	}
	// The partial line is gone from disk, so the next append starts a fresh line.
	data, _ := os.ReadFile(filepath.Join(dir, "replay.log"))
	if string(data) != "aa 2000\n" {
		t.Fatalf("log not truncated to the last newline: %q", data)
	}
	if err := c.take("cc", 3000, 1000); err != nil {
		t.Fatal(err)
	}
	c.close()
	c2, err := openReplayCache(dir, 1000)
	if err != nil {
		t.Fatalf("restart after append: %v", err)
	}
	defer c2.close()
	if len(c2.seen) != 2 {
		t.Fatalf("append after torn tail glued onto the partial line: %v", c2.seen)
	}
}

func TestExpiredKeysPrunedWhileRunning(t *testing.T) {
	c, err := openReplayCache(t.TempDir(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.take("short", 1100, 1000); err != nil {
		t.Fatal(err)
	}
	if err := c.take("long", 5000, 1000); err != nil {
		t.Fatal(err)
	}
	// No restart: a later request sweeps the expired key from memory.
	if err := c.take("third", 6000, 1200); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.seen["short"]; ok {
		t.Fatal("expired key still held in memory while running")
	}
	if len(c.seen) != 2 {
		t.Fatalf("want 2 live keys, got %d", len(c.seen))
	}
}
