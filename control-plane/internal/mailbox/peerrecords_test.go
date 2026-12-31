package mailbox

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	meshv1 "github.com/openinfra/network/protocol/generated/go/mesh/v1"
	"google.golang.org/protobuf/proto"
)

// The Agent writes this vector (provider-agent/crates/agent-chain,
// peer_record tests); both sides must build the same signed bytes.
func TestPeerRecordSignaturesMatchTheAgents(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "provider-agent", "crates", "agent-chain", "testdata", "peer-record-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Genesis        string `json:"genesis"`
		Provider       string `json:"provider"`
		Record         string `json:"record"`
		FetchBlock     uint64 `json:"fetch_block"`
		FetchSignature string `json:"fetch_signature"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	decode := func(text string) []byte {
		out, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	genesis := [32]byte(decode(vector.Genesis))
	provider := [32]byte(decode(vector.Provider))
	record, err := decodePeerRecord(decode(vector.Record))
	if err != nil {
		t.Fatal(err)
	}
	if !verifyProvider(provider, peerRecordSignedMessage(genesis, record), record.Signature) {
		t.Fatal("the Agent's record signature does not verify")
	}
	fetch := peerRecordFetchMessage(genesis, record.RecipientLeaseId, vector.FetchBlock)
	if !verifyProvider(provider, fetch, decode(vector.FetchSignature)) {
		t.Fatal("the Agent's fetch signature does not verify")
	}
}

type meshChain struct {
	genesis     [32]byte
	finalized   uint64
	leases      map[uint64]LeaseFacts
	memberships map[uint64]Membership
	// present maps an account to the key it rotated to.
	present map[[32]byte][32]byte
	// heads counts the times the finalized head was fixed.
	heads int
}

type meshHead struct{ *meshChain }

func (h meshHead) FinalizedBlock() uint64 { return h.finalized }

func (c *meshChain) AtHead(context.Context) (MeshHead, error) {
	c.heads++
	return meshHead{c}, nil
}

// LeaseSigner: the mesh double has no key changes, so the consumer signs for itself.
func (c *meshChain) LeaseSigner(ctx context.Context, id uint64) (LeaseFacts, bool, [32]byte, error) {
	facts, exists, err := c.Lease(ctx, id)
	return facts, exists, facts.Consumer, err
}

func (c *meshChain) Lease(_ context.Context, id uint64) (LeaseFacts, bool, error) {
	facts, ok := c.leases[id]
	return facts, ok, nil
}
func (c *meshChain) Confirmed(context.Context, uint64) (bool, error) { return true, nil }
func (c *meshChain) Genesis(context.Context) ([32]byte, error)       { return c.genesis, nil }
func (c *meshChain) FinalizedBlock(context.Context) (uint64, error) {
	return c.finalized, nil
}
func (h meshHead) PresentKey(_ context.Context, account [32]byte) ([32]byte, error) {
	if key, ok := h.present[account]; ok {
		return key, nil
	}
	return account, nil
}
func (h meshHead) Membership(_ context.Context, id uint64) (Membership, bool, error) {
	membership, ok := h.memberships[id]
	return membership, ok, nil
}

type mesh struct {
	t      *testing.T
	chain  *meshChain
	server *Server
	url    string
	keys   map[uint64]ed25519.PrivateKey
}

// Leases 1 and 2 are in one network, 3 is in another.
func newMesh(t *testing.T) *mesh {
	chain := &meshChain{genesis: [32]byte{1}, finalized: 1000, leases: map[uint64]LeaseFacts{}, memberships: map[uint64]Membership{}, present: map[[32]byte][32]byte{}}
	m := &mesh{t: t, chain: chain, keys: map[uint64]ed25519.PrivateKey{}}
	for id := uint64(1); id <= 3; id++ {
		key := ed25519.NewKeyFromSeed(filled(byte(10+id), 32))
		m.keys[id] = key
		chain.leases[id] = LeaseFacts{State: LeaseStateActive, Provider: [32]byte(key.Public().(ed25519.PublicKey))}
		chain.memberships[id] = Membership{Consumer: [32]byte{2}, NetworkTag: [32]byte{3}, WgPublicKey: filled(byte(id), 32)}
	}
	chain.memberships[3] = Membership{Consumer: [32]byte{2}, NetworkTag: [32]byte{4}, WgPublicKey: filled(3, 32)}
	m.server = NewServer(NewStore(8), chain, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.server.EnablePeerRecords(chain, 8)
	server := httptest.NewServer(m.server.Handler())
	t.Cleanup(server.Close)
	m.url = server.URL
	return m
}

func filled(value byte, length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = value
	}
	return out
}

func (m *mesh) record(sender, recipient, sequence uint64) *meshv1.PeerRecord {
	membership := m.chain.memberships[sender]
	record := &meshv1.PeerRecord{
		Consumer:             membership.Consumer[:],
		NetworkTag:           membership.NetworkTag[:],
		SenderLeaseId:        sender,
		RecipientLeaseId:     recipient,
		WgPublicKey:          membership.WgPublicKey,
		RecipientWgPublicKey: m.chain.memberships[recipient].WgPublicKey,
		Sequence:             sequence,
		DeadlineBlock:        1600,
		Sealed:               []byte("sealed to the recipient"),
	}
	record.Signature = ed25519.Sign(m.keys[sender], peerRecordSignedMessage(m.chain.genesis, record))
	return record
}

func (m *mesh) send(method, path string, body []byte, header http.Header) (int, []byte) {
	request, err := http.NewRequest(method, m.url+path, strings.NewReader(string(body)))
	if err != nil {
		m.t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		m.t.Fatal(err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		m.t.Fatal(err)
	}
	return response.StatusCode, answer
}

func (m *mesh) put(recipient, sender uint64, record *meshv1.PeerRecord) int {
	body, err := proto.Marshal(record)
	if err != nil {
		m.t.Fatal(err)
	}
	path := peerRecordsPathBase + strconv.FormatUint(recipient, 10) + "/" + strconv.FormatUint(sender, 10)
	status, _ := m.send(http.MethodPut, path, body, nil)
	return status
}

func (m *mesh) get(recipient uint64, signer, block uint64) (int, [][]byte) {
	signature := ed25519.Sign(m.keys[signer], peerRecordFetchMessage(m.chain.genesis, recipient, block))
	header := http.Header{}
	header.Set(BlockHeader, strconv.FormatUint(block, 10))
	header.Set(ProviderSignatureHeader, hex.EncodeToString(signature))
	status, body := m.send(http.MethodGet, peerRecordsPathBase+strconv.FormatUint(recipient, 10), nil, header)
	if status != http.StatusOK {
		return status, nil
	}
	list := &meshv1.PeerRecordList{}
	if err := proto.Unmarshal(body, list); err != nil {
		m.t.Fatal(err)
	}
	return status, list.Records
}

func (m *mesh) expect(what string, got, want int) {
	m.t.Helper()
	if got != want {
		m.t.Errorf("%s: HTTP %d, want %d", what, got, want)
	}
}

func TestOnlyAMembersProviderPutsARecord(t *testing.T) {
	m := newMesh(t)
	m.expect("a member's record", m.put(2, 1, m.record(1, 2, 5)), 200)
	m.expect("the same again", m.put(2, 1, m.record(1, 2, 5)), 200)
	m.expect("an older one", m.put(2, 1, m.record(1, 2, 4)), 409)
	m.expect("another at the same sequence", func() int {
		record := m.record(1, 2, 5)
		record.DeadlineBlock = 1601
		record.Signature = ed25519.Sign(m.keys[1], peerRecordSignedMessage(m.chain.genesis, record))
		return m.put(2, 1, record)
	}(), 409)

	forged := m.record(1, 2, 6)
	forged.Signature = ed25519.Sign(m.keys[2], peerRecordSignedMessage(m.chain.genesis, forged))
	m.expect("signed by another provider", m.put(2, 1, forged), 403)
	altered := m.record(1, 2, 6)
	altered.Sealed = []byte("something else")
	m.expect("altered after signing", m.put(2, 1, altered), 403)
	m.expect("another network's member", m.put(2, 3, m.record(3, 2, 1)), 403)
	stranger := m.record(1, 3, 1)
	m.expect("to another network", m.put(3, 1, stranger), 403)
	m.expect("under another path", m.put(3, 1, m.record(1, 2, 7)), 400)
	m.expect("to itself", m.put(1, 1, m.record(1, 1, 1)), 400)

	rotated := m.record(1, 2, 8)
	m.chain.memberships[2] = Membership{Consumer: [32]byte{2}, NetworkTag: [32]byte{3}, WgPublicKey: filled(9, 32)}
	m.expect("for a key the recipient dropped", m.put(2, 1, rotated), 403)

	if held := m.server.peers.list(2); len(held) != 1 {
		t.Fatalf("held %d records, want the first only", len(held))
	}
}

func TestOnlyTheRecipientsProviderFetches(t *testing.T) {
	m := newMesh(t)
	m.expect("put", m.put(2, 1, m.record(1, 2, 5)), 200)
	status, records := m.get(2, 2, 1000)
	m.expect("the recipient", status, 200)
	if len(records) != 1 {
		t.Fatalf("got %d records", len(records))
	}
	// The sender, a block long gone, one far ahead.
	for _, refused := range [][2]uint64{{1, 1000}, {2, 1000 - peerFetchWindowBlocks - 1}, {2, 1000 + peerFetchWindowBlocks + 1}} {
		status, _ := m.get(2, refused[0], refused[1])
		m.expect("refused fetch", status, 403)
	}
	status, _ = m.send(http.MethodGet, peerRecordsPathBase+"2", nil, nil)
	m.expect("unsigned", status, 400)
}

func TestRecordsGoWhenTheRecipientsLeaseEnds(t *testing.T) {
	m := newMesh(t)
	m.expect("put", m.put(2, 1, m.record(1, 2, 5)), 200)
	// Confirmation, which ends a spec envelope, does not end these.
	m.server.SweepOnce(context.Background())
	if len(m.server.peers.list(2)) != 1 {
		t.Fatal("dropped while the lease runs")
	}
	facts := m.chain.leases[2]
	facts.State = LeaseStateExpired
	m.chain.leases[2] = facts
	m.server.SweepOnce(context.Background())
	if len(m.server.peers.list(2)) != 0 {
		t.Fatal("kept after the lease ended")
	}
	status, _ := m.get(2, 2, 1000)
	m.expect("fetch after the end", status, 410)
}

func TestPeerRecordStoreBounds(t *testing.T) {
	store := NewPeerRecordStore(1)
	for sender := uint64(1); sender <= maxSendersPerRecipient+3; sender++ {
		if err := store.put(1, sender, 0, heldPeerRecord{sequence: 1, deadline: 10, bytes: []byte{byte(sender)}}); err != nil {
			t.Fatal(err)
		}
	}
	held := store.list(1)
	if len(held) != maxSendersPerRecipient || held[0].sender != 4 {
		t.Fatalf("held %d, first %d: the oldest puts go first", len(held), held[0].sender)
	}
	if err := store.put(2, 1, 0, heldPeerRecord{}); err != ErrStoreFull {
		t.Fatalf("a second recipient: %v", err)
	}
}

func TestOneRequestReadsOneHead(t *testing.T) {
	m := newMesh(t)
	m.expect("put", m.put(2, 1, m.record(1, 2, 5)), 200)
	status, _ := m.get(2, 2, 1000)
	m.expect("get", status, 200)
	if m.chain.heads != 2 {
		t.Fatalf("%d heads for two requests", m.chain.heads)
	}
}

func TestPeerRecordStoreBoundsItsBytes(t *testing.T) {
	store := NewPeerRecordStore(8)
	store.maxBytes = 10
	record := func(sequence uint64, size int) heldPeerRecord {
		return heldPeerRecord{sequence: sequence, deadline: 100, bytes: filled(1, size)}
	}
	expect := func(what string, got, want error) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	expect("first", store.put(1, 1, 0, record(1, 6)), nil)
	expect("over", store.put(2, 1, 0, record(1, 5)), ErrStoreFull)
	expect("a longer replacement that does not fit", store.put(1, 1, 0, record(2, 11)), ErrStoreFull)
	expect("a replacement counts once", store.put(1, 1, 0, record(3, 10)), nil)
	store.forget(1)
	expect("freed", store.put(2, 1, 0, record(1, 10)), nil)
	store.drop(2, store.list(2)[0])
	if store.size != 0 {
		t.Errorf("%d bytes counted for nothing held", store.size)
	}
}

func TestASourceOfFalseSignaturesIsTurnedAway(t *testing.T) {
	m := newMesh(t)
	forged := m.record(1, 2, 6)
	forged.Signature = ed25519.Sign(m.keys[2], peerRecordSignedMessage(m.chain.genesis, forged))
	// The peer PUTs share the unproven-request budget of every route (provePut): a forged PUT takes one.
	for range DefaultUnprovenPutsPerSourcePerMinute {
		m.expect("forged", m.put(2, 1, forged), 403)
	}
	read := m.chain.heads
	m.expect("past the bound", m.put(2, 1, forged), 429)
	if m.chain.heads != read {
		t.Fatal("the chain was read for a source past its bound")
	}
}

func TestAnIPv6SourceIsCountedByItsPrefix(t *testing.T) {
	for address, want := range map[string]string{
		"[2001:db8:1:2:3:4:5:6]:40000": "2001:db8:1:2::",
		"[2001:db8:1:2:ffff::1]:9":     "2001:db8:1:2::",
		"203.0.113.7:40000":            "203.0.113.7",
		"[::ffff:203.0.113.7]:1":       "::ffff:203.0.113.7",
	} {
		if got := source(&http.Request{RemoteAddr: address}); got != want {
			t.Errorf("%s counts as %s, want %s", address, got, want)
		}
	}
}

// signedBy rewrites the record's signature with another key.
func (m *mesh) signedBy(record *meshv1.PeerRecord, key ed25519.PrivateKey) *meshv1.PeerRecord {
	record.Signature = ed25519.Sign(key, peerRecordSignedMessage(m.chain.genesis, record))
	return record
}

// ADR-049 Amendment 6: the present key signs, and a replaced key leaves
// nothing behind that the new one has to pass.
func TestARotatedProviderSignsWithItsPresentKey(t *testing.T) {
	m := newMesh(t)
	m.expect("before the rotation", m.put(2, 1, m.record(1, 2, 1500)), 200)
	next := ed25519.NewKeyFromSeed(filled(99, 32))
	m.chain.present[m.chain.leases[1].Provider] = [32]byte(next.Public().(ed25519.PublicKey))

	_, records := m.get(2, 2, 1000)
	if len(records) != 0 {
		t.Fatal("served a record signed by a replaced key")
	}
	m.expect("the replaced key", m.put(2, 1, m.record(1, 2, 1501)), 403)
	m.expect("the present key, a lower sequence", m.put(2, 1, m.signedBy(m.record(1, 2, 1001), next)), 200)

	// The recipient's fetch is checked the same way.
	m.chain.present[m.chain.leases[2].Provider] = [32]byte(next.Public().(ed25519.PublicKey))
	status, _ := m.get(2, 2, 1000)
	m.expect("fetch under the replaced key", status, 403)
	m.keys[2] = next
	status, _ = m.get(2, 2, 1000)
	m.expect("fetch under the present key", status, 200)
}

func TestARecordsDeadlineAndSequenceAreBounded(t *testing.T) {
	m := newMesh(t)
	bounded := func(sequence, deadline uint64) int {
		record := m.record(1, 2, sequence)
		record.DeadlineBlock = deadline
		return m.put(2, 1, m.signedBy(record, m.keys[1]))
	}
	m.expect("expired", bounded(1, 1000), 422)
	m.expect("too far ahead", bounded(1, 1000+maxPeerValidityBlocks+1), 422)
	m.expect("a sequence above the deadline", bounded(1601, 1600), 422)
	m.expect("the furthest", bounded(1000+maxPeerValidityBlocks, 1000+maxPeerValidityBlocks), 200)

	m.chain.finalized = 1000 + maxPeerValidityBlocks
	_, records := m.get(2, 2, m.chain.finalized)
	if len(records) != 0 {
		t.Fatal("served an expired record")
	}
}

func TestPeerRecordsAreOffUnlessEnabled(t *testing.T) {
	server := NewServer(NewStore(8), &meshChain{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, peerRecordsPathBase+"1", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("HTTP %d", recorder.Code)
	}
}

func TestDecodeMembership(t *testing.T) {
	value := append(filled(1, 32), filled(2, 32)...)
	value = append(value, 4)
	without := binary.LittleEndian.AppendUint64(append(append([]byte{}, value...), 0), 10)
	with := binary.LittleEndian.AppendUint64(append(append(append([]byte{}, value...), 1), filled(3, 32)...), 10)
	membership, err := decodeMembership(without)
	if err != nil || membership.WgPublicKey != nil || membership.Consumer[0] != 1 || membership.NetworkTag[0] != 2 {
		t.Fatalf("%+v %v", membership, err)
	}
	membership, err = decodeMembership(with)
	if err != nil || len(membership.WgPublicKey) != 32 || membership.WgPublicKey[0] != 3 {
		t.Fatalf("%+v %v", membership, err)
	}
	for _, bad := range [][]byte{nil, value, without[:len(without)-1], append(with, 0)} {
		if _, err := decodeMembership(bad); err == nil {
			t.Fatalf("read %d bytes", len(bad))
		}
	}
}
