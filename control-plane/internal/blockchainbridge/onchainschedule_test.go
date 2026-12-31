package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

func sampleScheduleRequest() ScheduleRequest {
	var hash [32]byte
	for i := range hash {
		hash[i] = byte(0xA0 + i%16)
	}
	return ScheduleRequest{
		WorkloadIDHash:   hash,
		Profile:          1,
		CPUMillicores:    1500,
		RAMMB:            256,
		StorageGB:        4,
		RequiredZone:     "eu",
		MinReputationBps: 5050,
		RequiresVM:       true,
		DurationBlocks:   20,
	}
}

// TestEncodeScheduleWorkloadCallGoldenBytes pins the exact SCALE layout the
// runtime decodes (blockchain/pallets/scheduling/src/lib.rs's
// schedule_workload argument order) byte for byte, field by field.
func TestEncodeScheduleWorkloadCallGoldenBytes(t *testing.T) {
	req := sampleScheduleRequest()
	call, err := EncodeScheduleWorkloadCall(req, SpecVersionCustodialV1)
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	want = append(want, 19, 0)                        // pallet 19, call_index 0
	want = append(want, req.WorkloadIDHash[:]...)     // workload_id_hash
	want = append(want, 1)                            // profile
	want = append(want, 0xDC, 0x05, 0x00, 0x00)       // cpu 1500 u32 LE
	want = append(want, 0x00, 0x01, 0, 0, 0, 0, 0, 0) // ram 256 u64 LE
	want = append(want, 0x04, 0, 0, 0, 0, 0, 0, 0)    // storage 4 u64 LE
	want = append(want, 0)                            // gpu_count
	want = append(want, 0x08, 'e', 'u')               // compact(2) "eu"
	want = append(want, 0xBA, 0x13)                   // min_reputation_bps 5050 u16 LE
	want = append(want, 1)                            // requires_vm
	want = append(want, 20, 0, 0, 0)                  // duration u32 LE
	want = append(want, 1)                            // spec_version v1
	want = append(want, 0)                            // delivery: compact(0)
	if hex.EncodeToString(call) != hex.EncodeToString(want) {
		t.Fatalf("schedule_workload encoding drifted:\n got  %x\n want %x", call, want)
	}
}

func TestEncodeScheduleWorkloadCallRefusesCallerErrors(t *testing.T) {
	bad := map[string]func(*ScheduleRequest){
		"zero duration":     func(r *ScheduleRequest) { r.DurationBlocks = 0 },
		"absurd duration":   func(r *ScheduleRequest) { r.DurationBlocks = maxScheduleDurationBlocks + 1 },
		"zone over 64":      func(r *ScheduleRequest) { r.RequiredZone = strings.Repeat("z", 65) },
		"reputation > 100%": func(r *ScheduleRequest) { r.MinReputationBps = 10_001 },
	}
	for name, mutate := range bad {
		req := sampleScheduleRequest()
		mutate(&req)
		if _, err := EncodeScheduleWorkloadCall(req, SpecVersionCustodialV1); err == nil {
			t.Errorf("%s: expected a refusal", name)
		}
	}
}

// TestScheduleWorkloadSourceDriftGuard pins the call's index and argument
// order against the pallet source (the setOnChainScheduling idiom: a line
// scan that detects drift, not a Rust parser).
func TestScheduleWorkloadSourceDriftGuard(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "blockchain", "pallets", "scheduling", "src", "lib.rs"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(source), "\n")
	fn := -1
	for i, line := range lines {
		if strings.Contains(line, "pub fn schedule_workload(") {
			fn = i
			break
		}
	}
	if fn < 0 {
		t.Fatal("pallet-scheduling has no `pub fn schedule_workload(`")
	}
	pattern := regexp.MustCompile(`#\[(?:pallet::)?call_index\((\d+)\)\]`)
	found := false
	for i := fn - 1; i >= fn-8 && i >= 0; i-- {
		if match := pattern.FindStringSubmatch(lines[i]); match != nil {
			found = true
			if match[1] != fmt.Sprint(scheduleWorkloadCallIndex) {
				t.Errorf("schedule_workload's call_index is %s, scheduleWorkloadCallIndex = %d", match[1], scheduleWorkloadCallIndex)
			}
			break
		}
	}
	if !found {
		t.Error("schedule_workload has no explicit call_index within 8 lines above it")
	}
	// The argument order the encoder emits.
	order := []string{"workload_id_hash: [u8; 32]", "profile: u8", "requirements: BoundedRequirements", "constraints: BoundedConstraints<T>", "duration: BlockNumberFor<T>", "spec_version: u8", "delivery: BoundedDelivery"}
	cursor := fn
	for _, argument := range order {
		next := -1
		for i := cursor; i < fn+12 && i < len(lines); i++ {
			if strings.Contains(lines[i], argument) {
				next = i
				break
			}
		}
		if next < 0 {
			t.Fatalf("schedule_workload's argument %q is missing or out of order -- the encoder must change with it", argument)
		}
		cursor = next
	}
}

// fakeScheduleChain is a finalized-state stand-in. Submitting an extrinsic
// calls onSubmit, which decides what (if anything) reaches finalized storage
// -- the way a real dispatch either lands a decision or fails silently.
type fakeScheduleChain struct {
	mu        sync.Mutex
	storage   map[string][]byte
	submitted [][]byte
	onSubmit  func(*fakeScheduleChain)
	// head is the finalized block number the fake reports (0 = 100).
	head uint64
	// refuse is how many of the next submissions the node refuses outright (1010, invalid).
	refuse int
}

const fakeScheduleHead = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func (f *fakeScheduleChain) del(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.storage, key)
}

func (f *fakeScheduleChain) put(key string, value []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.storage[key] = value
}

func (f *fakeScheduleChain) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     uint64            `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("decode: %v", err)
			return
		}
		reply := func(result string) { fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result) }
		switch req.Method {
		case "chain_getFinalizedHead":
			reply(fmt.Sprintf("%q", fakeScheduleHead))
		case "chain_getHeader":
			head := f.head
			if head == 0 {
				head = 100
			}
			reply(fmt.Sprintf(`{"parentHash":%q,"number":"0x%x","stateRoot":%q,"extrinsicsRoot":%q}`, fakeScheduleHead, head, fakeScheduleHead, fakeScheduleHead))
		case "chain_getBlockHash":
			reply(fmt.Sprintf("%q", fakeScheduleHead))
		case "state_getRuntimeVersion":
			reply(fmt.Sprintf(`{"specVersion":%d,"transactionVersion":%d}`, supportedSpecVersion, supportedTransactionVersion))
		case "system_accountNextIndex":
			reply("0")
		case "state_getStorage":
			var key string
			_ = json.Unmarshal(req.Params[0], &key)
			f.mu.Lock()
			value, ok := f.storage[key]
			f.mu.Unlock()
			if !ok {
				reply("null")
				return
			}
			reply(fmt.Sprintf("%q", "0x"+hex.EncodeToString(value)))
		case "author_submitExtrinsic":
			var encoded string
			_ = json.Unmarshal(req.Params[0], &encoded)
			raw, err := decodeHex(encoded)
			if err != nil {
				t.Errorf("decode extrinsic: %v", err)
				return
			}
			f.mu.Lock()
			f.submitted = append(f.submitted, raw)
			refused := f.refuse > 0
			if refused {
				f.refuse--
			}
			hook := f.onSubmit
			f.mu.Unlock()
			if refused {
				// A refused transaction is not in the pool (NL5).
				writeRPC(t, w, req.ID, nil, &RPCError{Code: 1010, Message: "Invalid Transaction"})
				return
			}
			if hook != nil {
				hook(f)
			}
			hash := blake2b.Sum256(raw)
			reply(fmt.Sprintf(`"0x%x"`, hash[:]))
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
		}
	}
}

func newScheduleTestRegistrar(t *testing.T, chain *fakeScheduleChain) *Registrar {
	t.Helper()
	server := httptest.NewServer(chain.handler(t))
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	registrar := newTipBumpTestRegistrar(t, rpc)
	registrar.pollInterval = 5 * time.Millisecond
	return registrar
}

func leaseRecord(provider, consumer [32]byte, hash [32]byte) []byte {
	value := append(append(append([]byte{}, provider[:]...), consumer[:]...), hash[:]...)
	value = binary.LittleEndian.AppendUint32(value, 100)
	value = binary.LittleEndian.AppendUint32(value, 120)
	return append(value, 0) // Created
}

func installDecision(chain *fakeScheduleChain, hash [32]byte, leaseID uint64, consumer, provider [32]byte) {
	index := binary.LittleEndian.AppendUint64(nil, leaseID)
	index = append(index, consumer[:]...)
	chain.put(ScheduledWorkloadStorageKey(hash), index)
	chain.put(leaseStorageKey(leaseID), leaseRecord(provider, consumer, hash))
}

func enableFlag(chain *fakeScheduleChain, enabled byte) {
	chain.put(onChainSchedulingEnabledStorageKey(), []byte{enabled})
}

func providerAccount(b byte) (account [32]byte) {
	for i := range account {
		account[i] = b
	}
	return account
}

// The decision is read from FINALIZED storage after the bridge submits, and
// names the provider the chain chose -- not anything the bridge supplied.
func TestScheduleWorkloadReturnsTheFinalizedDecision(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	req := sampleScheduleRequest()
	chosen := providerAccount(0x77)
	enableFlag(chain, 1)
	chain.onSubmit = func(c *fakeScheduleChain) {
		installDecision(c, req.WorkloadIDHash, 1<<32+9, registrar.account, chosen)
	}

	decision, err := registrar.ScheduleWorkload(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if decision.LeaseID != 1<<32+9 || decision.Provider != chosen || decision.Consumer != registrar.account {
		t.Fatalf("decision = %+v", decision)
	}
	if decision.FinalizedBlockNumber != 100 || hex.EncodeToString(decision.FinalizedBlockHash) != strings.TrimPrefix(fakeScheduleHead, "0x") {
		t.Fatalf("the finalized evidence is wrong: %+v", decision)
	}
	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d extrinsics, want exactly one", len(chain.submitted))
	}
}

// Replay of a stale decision: a decision already on record is returned with
// NOTHING submitted -- even with the flag now off (the flag gates NEW
// decisions only).
func TestScheduleWorkloadReplayReturnsTheRecordedDecisionWithoutSubmitting(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	req := sampleScheduleRequest()
	enableFlag(chain, 0)
	installDecision(chain, req.WorkloadIDHash, 1<<32+3, registrar.account, providerAccount(0x11))

	decision, err := registrar.ScheduleWorkload(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if decision.LeaseID != 1<<32+3 || decision.Provider != providerAccount(0x11) {
		t.Fatalf("decision = %+v", decision)
	}
	if len(chain.submitted) != 0 {
		t.Fatal("a replay must not submit anything")
	}
}

func TestScheduleWorkloadRefusesADecisionOwnedByAnotherConsumer(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	req := sampleScheduleRequest()
	installDecision(chain, req.WorkloadIDHash, 1<<32+3, providerAccount(0x99), providerAccount(0x11))
	if _, err := registrar.ScheduleWorkload(context.Background(), req); !errors.Is(err, ErrWorkloadIDTaken) {
		t.Fatalf("err = %v, want ErrWorkloadIDTaken", err)
	}
	if len(chain.submitted) != 0 {
		t.Fatal("nothing may be submitted for a taken id")
	}
}

func TestScheduleWorkloadWithTheFlagOffSubmitsNothing(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	enableFlag(chain, 0)
	if _, err := registrar.ScheduleWorkload(context.Background(), sampleScheduleRequest()); !errors.Is(err, ErrOnChainSchedulingDisabled) {
		t.Fatalf("err = %v, want ErrOnChainSchedulingDisabled", err)
	}
	if len(chain.submitted) != 0 {
		t.Fatal("a disabled chain must not be submitted to")
	}
}

// A dispatch that fails (no eligible provider, ...) leaves no storage trace:
// the bridge reports a bounded ErrScheduleNotFinalized, never a decision it
// invented and never a hang.
func TestScheduleWorkloadThatNeverFinalizesTimesOutNamed(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	enableFlag(chain, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if _, err := registrar.ScheduleWorkload(ctx, sampleScheduleRequest()); !errors.Is(err, ErrScheduleNotFinalized) {
		t.Fatalf("err = %v, want ErrScheduleNotFinalized", err)
	}
}

// An index entry without its lease at the same finalized head is corruption
// (the two are written in one atomic dispatch), surfaced as an error.
func TestScheduleWorkloadRefusesAnIndexEntryWithoutItsLease(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	req := sampleScheduleRequest()
	index := binary.LittleEndian.AppendUint64(nil, 1<<32+1)
	index = append(index, registrar.account[:]...)
	chain.put(ScheduledWorkloadStorageKey(req.WorkloadIDHash), index)
	if _, err := registrar.ScheduleWorkload(context.Background(), req); err == nil || errors.Is(err, ErrScheduleNotFinalized) {
		t.Fatalf("err = %v, want a hard corruption error", err)
	}
}

// LookupOrder submits nothing, finds a lease that was already given back, and
// never takes another consumer's.
func TestLookupOrderReadsWhatTheChainMadeOfAnOrder(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 321}
	registrar := newScheduleTestRegistrar(t, chain)
	hash := sampleScheduleRequest().WorkloadIDHash
	const leaseID = uint64(1)<<32 + 4

	lookup, err := registrar.LookupOrder(context.Background(), hash)
	if err != nil || lookup.Found || lookup.FinalizedBlock != 321 {
		t.Fatalf("no entry: %+v, %v", lookup, err)
	}
	installDecision(chain, hash, leaseID, registrar.Account(), providerAccount(0x42))
	lookup, err = registrar.LookupOrder(context.Background(), hash)
	if err != nil || !lookup.Found || lookup.LeaseID != leaseID || lookup.Provider != providerAccount(0x42) {
		t.Fatalf("our lease: %+v, %v", lookup, err)
	}
	chain.del(leaseStorageKey(leaseID))
	lookup, err = registrar.LookupOrder(context.Background(), hash)
	if err != nil || !lookup.Found || lookup.LeaseID != leaseID {
		t.Fatalf("our lease, already gone: %+v, %v", lookup, err)
	}
	installDecision(chain, hash, leaseID, providerAccount(0x99), providerAccount(0x42))
	lookup, err = registrar.LookupOrder(context.Background(), hash)
	if err != nil || lookup.Found {
		t.Fatalf("another consumer's lease: %+v, %v", lookup, err)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("%d transactions were submitted", len(chain.submitted))
	}
}
