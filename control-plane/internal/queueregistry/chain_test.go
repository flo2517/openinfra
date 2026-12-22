package queueregistry

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// fakeRPC answers the three calls the reader makes. storage maps a key to its
// hex value; a missing key answers null. Every call is recorded.
type fakeRPC struct {
	height  string
	storage map[string]string
	fail    bool
	calls   []string
}

func (f *fakeRPC) Call(method string, params ...any) (json.RawMessage, error) {
	f.calls = append(f.calls, method)
	if f.fail {
		return nil, errors.New("node down")
	}
	switch method {
	case "chain_getFinalizedHead":
		return json.RawMessage(`"0xfinal"`), nil
	case "chain_getHeader":
		if params[0] != "0xfinal" {
			return nil, fmt.Errorf("header of %v", params[0])
		}
		return json.RawMessage(fmt.Sprintf(`{"number":%q}`, f.height)), nil
	case "state_getStorage":
		if params[1] != "0xfinal" {
			return nil, fmt.Errorf("storage read at %v, want the finalized block", params[1])
		}
		v, ok := f.storage[params[0].(string)]
		if !ok {
			return json.RawMessage("null"), nil
		}
		return json.Marshal(v)
	}
	return nil, fmt.Errorf("unexpected method %s", method)
}

// Known Substrate vector: twox128("System") is the prefix of every System.Account key.
func TestTwox128MatchesSubstrate(t *testing.T) {
	if got := hex.EncodeToString(twox128([]byte("System"))); got != "26aa394eea5630e07c48ae0c9558cef7" {
		t.Fatalf("twox128(System) = %s", got)
	}
}

func TestStorageKeyLayout(t *testing.T) {
	var h [32]byte
	h[0] = 9
	k := StorageKey("QueueRegistry", h)
	if len(k) != 16+16+16+32 {
		t.Fatalf("key length %d", len(k))
	}
	if !bytes.Equal(k[:16], twox128([]byte("QueueRegistry"))) || !bytes.Equal(k[16:32], twox128([]byte("Queues"))) {
		t.Fatal("key prefix must be the pallet and item hashes")
	}
	if !bytes.Equal(k[48:], h[:]) {
		t.Fatal("the key must end with the queue id hash itself (Blake2_128Concat)")
	}
}

func encodeRecord(owner, commitment [32]byte, version uint32, retired byte) []byte {
	out := append(append([]byte(nil), owner[:]...), commitment[:]...)
	out = binary.LittleEndian.AppendUint32(out, version)
	return append(out, retired)
}

func TestDecodeRecordAndItsRefusals(t *testing.T) {
	var owner, commit [32]byte
	owner[0], commit[0] = 1, 2
	r, err := DecodeRecord(encodeRecord(owner, commit, 3, 1))
	if err != nil || !r.Found || r.Owner != owner || r.Commitment != commit || r.Version != 3 || !r.Retired {
		t.Fatalf("decode = %+v %v", r, err)
	}
	if _, err := DecodeRecord(encodeRecord(owner, commit, 3, 2)); err == nil {
		t.Fatal("a retired flag other than 0 or 1 must be refused")
	}
	if _, err := DecodeRecord(encodeRecord(owner, commit, 3, 0)[:60]); err == nil {
		t.Fatal("a short record must be refused")
	}
}

// The reader feeds the real admission: a queue committed on chain is admitted
// at the finalized block, and a missing or mismatched record is refused.
func TestReaderFeedsAdmission(t *testing.T) {
	producer, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var owner, replicas [32]byte
	owner[0], replicas[0] = 5, 4
	queueID := []byte("orders")
	policy := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3,
		Owner: owner, Producers: [][]byte{producer.PublicKey()}, Consumers: [][32]byte{{7}}}
	ph, err := tenantclient.PolicyHash(policy)
	if err != nil {
		t.Fatal(err)
	}
	commit := tenantclient.QueueCommitment(queueID, owner, replicas, ph)
	idHash := tenantclient.QueueIDHash(owner, queueID)
	key := "0x" + hex.EncodeToString(StorageKey(DefaultPallet, idHash))
	rpc := &fakeRPC{height: "0x64", storage: map[string]string{
		key: "0x" + hex.EncodeToString(encodeRecord(owner, commit, 1, 0)),
	}}
	a, err := Admit(NewChainReader(rpc, ""), queueID, policy, replicas)
	if err != nil {
		t.Fatalf("a committed queue must admit: %v", err)
	}
	if !a.AllowsProducer(producer.PublicKey()) || a.AdmittedAt != 100 {
		t.Fatalf("admission = %+v", a)
	}
	if !contains(rpc.calls, "state_getStorage") {
		t.Fatal("the record must be read with state_getStorage")
	}

	// A different policy under the same record refuses.
	other := policy
	other.MaxReceives = 4
	if _, err := Admit(NewChainReader(rpc, ""), queueID, other, replicas); !errors.Is(err, ErrCommitment) {
		t.Fatalf("a mismatched policy must refuse, got %v", err)
	}
	// An unknown queue refuses.
	empty := &fakeRPC{height: "0x64", storage: map[string]string{}}
	if _, err := Admit(NewChainReader(empty, ""), queueID, policy, replicas); !errors.Is(err, ErrUnknownQueue) {
		t.Fatalf("an unknown queue must refuse, got %v", err)
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// A missing queue is Found false, not an error.
func TestMissingQueueIsNotFound(t *testing.T) {
	chain := NewChainReader(&fakeRPC{height: "0x64", storage: map[string]string{}}, "")
	rec, err := chain.Queue([32]byte{1})
	if err != nil || rec.Found {
		t.Fatalf("missing queue: %+v %v", rec, err)
	}
}

// An unreadable node is an error: the caller refuses.
func TestUnreadableNodeRefuses(t *testing.T) {
	chain := NewChainReader(&fakeRPC{fail: true}, "")
	if _, err := chain.FinalizedHeight(); err == nil {
		t.Fatal("height from an unreadable node must be an error")
	}
	if _, err := chain.Queue([32]byte{1}); err == nil {
		t.Fatal("a queue read from an unreadable node must be an error")
	}
}

func TestFinalizedHeightReadsTheHeaderNumber(t *testing.T) {
	chain := NewChainReader(&fakeRPC{height: "0x2a"}, "")
	n, err := chain.FinalizedHeight()
	if err != nil || n != 42 {
		t.Fatalf("height = %d %v", n, err)
	}
}

// The HTTP client decodes a JSON-RPC error into an error.
func TestHTTPRPCSurfacesAnRPCError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			t.Errorf("content type %q", r.Header.Get("Content-Type"))
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"no such block"}}`))
	}))
	defer srv.Close()
	if _, err := NewHTTPRPC(srv.URL).Call("chain_getHeader", "0x00"); err == nil || !strings.Contains(err.Error(), "no such block") {
		t.Fatalf("want the rpc error, got %v", err)
	}
}
