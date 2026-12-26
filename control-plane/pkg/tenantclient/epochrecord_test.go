package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func fixed(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b + byte(i)
	}
	return out
}

func TestDatabaseGroupHashVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/group-hash-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Domain       string `json:"domain"`
		GenesisHex   string `json:"genesis_hex"`
		GroupIDHex   string `json:"group_id_hex"`
		ServerKeyHex string `json:"server_key_hex"`
		WriterHex    string `json:"writer_hex"`
		GroupHashHex string `json:"group_hash_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Domain != DatabaseGroupDomain {
		t.Fatalf("the vector's domain %q is not the constant %q", v.Domain, DatabaseGroupDomain)
	}
	dec := func(s string) [32]byte {
		var out [32]byte
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad hex %q", s)
		}
		copy(out[:], b)
		return out
	}
	got := DatabaseGroupHash(dec(v.GenesisHex), dec(v.GroupIDHex), dec(v.ServerKeyHex), dec(v.WriterHex))
	if hex.EncodeToString(got[:]) != v.GroupHashHex {
		t.Fatalf("group hash %x, the vector says %s", got, v.GroupHashHex)
	}
	// The group id is part of the hash: changing only it changes the hash (ADR-075 Amendment 2).
	other := DatabaseGroupHash(dec(v.GenesisHex), fixed(0x99), dec(v.ServerKeyHex), dec(v.WriterHex))
	if other == got {
		t.Fatal("the group hash does not depend on the group id")
	}
}

func TestEpochCallEncoding(t *testing.T) {
	resource, writer, hash := fixed(1), fixed(2), fixed(3)
	create := EncodeEpochCreateCall(resource, writer, hash)
	want := append([]byte{EpochPalletIndex, EpochCreateCallIndex}, append(append(resource[:], writer[:]...), hash[:]...)...)
	if !bytes.Equal(create, want) || len(create) != 2+96 {
		t.Fatalf("create call %x", create)
	}
	remove := EncodeEpochRemoveCall(resource)
	if !bytes.Equal(remove, append([]byte{25, 2}, resource[:]...)) {
		t.Fatalf("remove call %x", remove)
	}
}

// fakeEpochChain is a finalized store of Epochs entries: a submitted create or remove lands when `finalize` is
// true, otherwise nothing changes (the transaction is accepted but never final).
type fakeEpochChain struct {
	records  map[string][]byte
	submits  [][]byte
	finalize bool
	failSend error
}

func (f *fakeEpochChain) FinalizedHead(ctx context.Context) (string, error) { return "0xhead", nil }

func (f *fakeEpochChain) Storage(ctx context.Context, key, head string) ([]byte, bool, error) {
	v, ok := f.records[key]
	return v, ok, nil
}

func (f *fakeEpochChain) SubmitCall(ctx context.Context, call []byte) error {
	f.submits = append(f.submits, call)
	if !f.finalize {
		return f.failSend
	}
	resource := call[2:34]
	var r [32]byte
	copy(r[:], resource)
	key := keyFor(owner, r)
	if call[1] == EpochRemoveCallIndex {
		delete(f.records, key)
		return f.failSend
	}
	writer := call[34:66]
	hash := call[66:98]
	value := make([]byte, epochRecordLen)
	binary.LittleEndian.PutUint32(value[0:4], 1)
	copy(value[4:36], writer)
	copy(value[36:68], hash)
	binary.LittleEndian.PutUint64(value[68:76], 10)
	f.records[key] = value
	// The transaction may report an error even when it finalized (for example a reply lost in transit).
	return f.failSend
}

var owner = fixed(0x10)

func keyFor(account, resource [32]byte) string {
	return blockchainbridge.DoubleMapStorageKey(EpochPalletName, EpochStorageItem, account[:], resource[:])
}

func newFake(finalize bool) *fakeEpochChain {
	return &fakeEpochChain{records: map[string][]byte{}, finalize: finalize}
}

func TestEnsureCreatesOnceAndWaitsForFinality(t *testing.T) {
	resource, writer, hash := fixed(0x20), fixed(0x30), fixed(0x40)
	f := newFake(true)
	if err := EnsureEpochRecord(context.Background(), f, owner, resource, writer, hash, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(f.submits) != 1 {
		t.Fatalf("submitted %d calls, want 1", len(f.submits))
	}
	// A rerun finds the same record and signs nothing.
	if err := EnsureEpochRecord(context.Background(), f, owner, resource, writer, hash, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(f.submits) != 1 {
		t.Fatalf("a rerun signed again: %d calls", len(f.submits))
	}
}

func TestEnsureRefusesADifferentRecordAndChangesNothing(t *testing.T) {
	resource, hash := fixed(0x20), fixed(0x40)
	f := newFake(true)
	if err := EnsureEpochRecord(context.Background(), f, owner, resource, fixed(0x30), hash, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	err := EnsureEpochRecord(context.Background(), f, owner, resource, fixed(0x31), hash, time.Second, time.Millisecond)
	if !errors.Is(err, ErrEpochRecordMismatch) {
		t.Fatalf("a different writer: %v", err)
	}
	if len(f.submits) != 1 {
		t.Fatalf("a refusal signed something: %d calls", len(f.submits))
	}
}

func TestEnsureAfterASubmitErrorReadsAgain(t *testing.T) {
	resource, writer, hash := fixed(0x20), fixed(0x30), fixed(0x40)
	// The transaction reports an error, but the record finalized: the end condition is the record.
	f := newFake(true)
	f.failSend = errors.New("ResourceExists")
	if err := EnsureEpochRecord(context.Background(), f, owner, resource, writer, hash, time.Second, time.Millisecond); err != nil {
		t.Fatalf("a finalized record after an error must pass: %v", err)
	}
}

func TestEnsureTimesOutAsPending(t *testing.T) {
	resource, writer, hash := fixed(0x20), fixed(0x30), fixed(0x40)
	f := newFake(false)
	err := EnsureEpochRecord(context.Background(), f, owner, resource, writer, hash, 20*time.Millisecond, time.Millisecond)
	if !errors.Is(err, ErrEpochRecordPending) {
		t.Fatalf("want pending, got %v", err)
	}
	// Running the same command again, once the record is final, continues.
	f.finalize = true
	if err := EnsureEpochRecord(context.Background(), f, owner, resource, writer, hash, time.Second, time.Millisecond); err != nil {
		t.Fatalf("the rerun must continue after finality: %v", err)
	}
}

func TestRemoveOnlyWhenPresentAndIsFinal(t *testing.T) {
	resource, writer, hash := fixed(0x20), fixed(0x30), fixed(0x40)
	f := newFake(true)
	if err := EnsureEpochRecord(context.Background(), f, owner, resource, writer, hash, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEpochRecord(context.Background(), f, owner, resource, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(f.records) != 0 {
		t.Fatal("the record is still there after its removal")
	}
	// Absent: nothing is sent.
	before := len(f.submits)
	if err := RemoveEpochRecord(context.Background(), f, owner, resource, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(f.submits) != before {
		t.Fatal("a removal of an absent record was sent")
	}
}

func TestRemoveNotFinalIsPending(t *testing.T) {
	resource, writer, hash := fixed(0x20), fixed(0x30), fixed(0x40)
	f := newFake(true)
	if err := EnsureEpochRecord(context.Background(), f, owner, resource, writer, hash, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	f.finalize = false
	err := RemoveEpochRecord(context.Background(), f, owner, resource, 20*time.Millisecond, time.Millisecond)
	if !errors.Is(err, ErrEpochRecordPending) {
		t.Fatalf("want pending, got %v", err)
	}
}

// TestDatabaseOrderFixture ties the order the customer sends to the file the Agent's test reads. Every field of the
// database block is compared, so a field that drifts (such as the engine name) fails here before a run.
func TestDatabaseOrderFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/database-order-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Engine       string `json:"engine"`
		Version      uint32 `json:"version"`
		Image        string `json:"image"`
		Members      uint32 `json:"members"`
		StorageBytes uint64 `json:"storage_bytes"`
		MemoryBytes  int64  `json:"memory_bytes"`
		NanoCpus     int64  `json:"nano_cpus"`
		PidsLimit    int64  `json:"pids_limit"`
		Username     string `json:"username"`
		Database     string `json:"database"`
		ServerKeyHex string `json:"server_key_hex"`
		GroupIDHex   string `json:"group_id_hex"`
		ReuseLeaseID string `json:"reuse_lease_id"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	serverKey, _ := hex.DecodeString(v.ServerKeyHex)
	groupID, _ := hex.DecodeString(v.GroupIDHex)
	block := DatabaseBlock(DatabaseInputs{
		Image:        v.Image,
		StorageBytes: v.StorageBytes,
		MemoryBytes:  v.MemoryBytes,
		NanoCPUs:     v.NanoCpus,
		PidsLimit:    v.PidsLimit,
		ServerKey:    serverKey,
		GroupID:      groupID,
	})
	if block.GetEngine() != v.Engine || block.GetVersion() != v.Version || block.GetImage() != v.Image ||
		block.GetMembers() != v.Members || block.GetStorageBytes() != v.StorageBytes ||
		block.GetMemoryBytes() != v.MemoryBytes || block.GetNanoCpus() != v.NanoCpus ||
		block.GetPidsLimit() != v.PidsLimit || block.GetUsername() != v.Username ||
		block.GetDatabase() != v.Database || block.GetReuseLeaseId() != v.ReuseLeaseID ||
		!bytes.Equal(block.GetServerKey(), serverKey) || !bytes.Equal(block.GetGroupId(), groupID) {
		t.Fatalf("the database block differs from the shared order fixture: %+v", block)
	}
	if v.Engine != DatabaseEngine || v.Version != DatabaseEngineVersion {
		t.Fatalf("the fixture's engine %q/%d is not the hash's %q/%d", v.Engine, v.Version, DatabaseEngine, DatabaseEngineVersion)
	}
}
