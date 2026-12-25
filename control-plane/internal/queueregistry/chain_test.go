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
	owner, h := [32]byte{5}, [32]byte{9}
	k := StorageKey("QueueRegistry", owner, h)
	if len(k) != 16+16+2*(16+32) {
		t.Fatalf("key length %d", len(k))
	}
	if !bytes.Equal(k[:16], twox128([]byte("QueueRegistry"))) || !bytes.Equal(k[16:32], twox128([]byte("Queues"))) {
		t.Fatal("key prefix must be the pallet and item hashes")
	}
	if !bytes.Equal(k[48:80], owner[:]) || !bytes.Equal(k[96:], h[:]) {
		t.Fatal("the key must hold the owner, then the queue id hash (Blake2_128Concat)")
	}
}

// The key and value the runtime itself writes, checked on its side by the
// runtime test queue_registry_storage_layout.
func TestReaderMatchesTheRuntime(t *testing.T) {
	key := StorageKey(DefaultPallet, [32]byte(bytes.Repeat([]byte{5}, 32)), [32]byte(bytes.Repeat([]byte{9}, 32)))
	if got := hex.EncodeToString(key); got != "670cb6c350ddd61762549522235660d5b5cd230cad01da4acb0378dad6ed82e97761d915d8128235013205e44e6f9d400505050505050505050505050505050505050505050505050505050505050505c31a7a4064b2bdc1adbe1a0157befeb00909090909090909090909090909090909090909090909090909090909090909" {
		t.Fatalf("storage key = %s", got)
	}
	raw, err := hex.DecodeString("02020202020202020202020202020202020202020202020202020202020202020300000001")
	if err != nil {
		t.Fatal(err)
	}
	r, err := DecodeRecord(raw)
	if err != nil || !r.Found || r.Commitment != [32]byte(bytes.Repeat([]byte{2}, 32)) || r.Version != 3 || !r.Retired {
		t.Fatalf("record = %+v %v", r, err)
	}
}

func encodeRecord(commitment [32]byte, version uint32, retired byte) []byte {
	out := binary.LittleEndian.AppendUint32(append([]byte(nil), commitment[:]...), version)
	return append(out, retired)
}

func TestDecodeRecordAndItsRefusals(t *testing.T) {
	commit := [32]byte{2}
	r, err := DecodeRecord(encodeRecord(commit, 3, 1))
	if err != nil || !r.Found || r.Commitment != commit || r.Version != 3 || !r.Retired {
		t.Fatalf("decode = %+v %v", r, err)
	}
	if _, err := DecodeRecord(encodeRecord(commit, 3, 2)); err == nil {
		t.Fatal("a retired flag other than 0 or 1 must be refused")
	}
	if _, err := DecodeRecord(encodeRecord(commit, 3, 0)[:36]); err == nil {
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
	policy := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 1 << 20,
		Owner: owner, Producers: [][]byte{producer.PublicKey()}, Consumers: [][32]byte{{7}}}
	ph, err := tenantclient.PolicyHash(policy)
	if err != nil {
		t.Fatal(err)
	}
	commit := tenantclient.QueueCommitment(queueID, owner, replicas, ph)
	idHash := tenantclient.QueueIDHash(owner, queueID)
	key := "0x" + hex.EncodeToString(StorageKey(DefaultPallet, owner, idHash))
	rpc := &fakeRPC{height: "0x64", storage: map[string]string{
		key: "0x" + hex.EncodeToString(encodeRecord(commit, 1, 0)),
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
	rec, err := chain.Queue([32]byte{5}, [32]byte{1})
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
	if _, err := chain.Queue([32]byte{5}, [32]byte{1}); err == nil {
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
