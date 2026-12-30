package tenantclient

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"

	"golang.org/x/crypto/blake2b"
)

// --- the signing construction, pinned to the SAME committed vectors the
// bridge (registrar_mortal_test.go) and the Rust agent-chain codec
// (codec.rs's GO_SIGNING_PAYLOAD_HEX / GO_SIGNED_EXTRINSIC_HEX) verify:
// call = pallet 19 call 4 with lease_id 1, nonce 7, tip 0, spec_version 7,
// transaction_version 4, genesis 0xaa..aa, MORTAL era anchored at number
// 1000 with anchor hash 0xbb..bb, key seed 0x01..0x20. Since #230/ADR-046
// the era is mortal (the runtime refuses Immortal -- CheckMortalEra) and
// this client REUSES the bridge's own encoder (blockchainbridge.
// EncodeMortalEra) + anchor reader (FinalizedEraAnchor), so all three
// stacks pin identical bytes by construction. A drift in this client's
// signer fails here first.

const goSigningPayloadHex = "1304010000000000000085021c000700000004000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const goSignedExtrinsicHex = "c50184000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20004d4a108976676687a8af50d7dbb2c34dd9ae3b079ba6689da35d3e18c0f17405106fed1929788999203e3c7bf2e953fa257695914315dab30abe89841393cb0585021c0013040100000000000000"

func TestSigningPayloadMatchesTheCommittedCrossStackVector(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	client, err := NewClient("http://127.0.0.1:1", seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	call := []byte{19, 4, 1, 0, 0, 0, 0, 0, 0, 0}
	var genesis [32]byte
	for i := range genesis {
		genesis[i] = 0xaa
	}
	var anchorHash [32]byte
	for i := range anchorHash {
		anchorHash[i] = 0xbb
	}
	anchor := blockchainbridge.EraAnchor{Number: 1000, Hash: anchorHash}
	payload := client.SigningPayload(call, 7,
		blockchainbridge.RuntimeVersion{SpecVersion: 7, TransactionVersion: 4}, genesis, anchor)
	if got := hex.EncodeToString(payload); got != goSigningPayloadHex {
		t.Fatalf("signing payload drifted from the committed vector:\ngot  %s\nwant %s", got, goSigningPayloadHex)
	}

	// The full extrinsic: the same signature + assembly the vector pins.
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	signature := ed25519.Sign(privateKey, payload)
	var account [32]byte
	for i := range account {
		account[i] = byte(i + 1)
	}
	extrinsic := BuildSignedExtrinsic(account, call, 7, signature, anchor)
	if got := hex.EncodeToString(extrinsic); got != goSignedExtrinsicHex {
		t.Fatalf("signed extrinsic drifted from the committed vector:\ngot  %s\nwant %s", got, goSignedExtrinsicHex)
	}
}

// --- the account derivation (tenantctl account --wallet) --------------------

// The account IS the seed's public key (ADR-045 §1). Pinned for two fixed
// seeds so a derivation drift fails here: `tenantctl account --wallet` feeds
// deployments/scripts/fund-dev-providers.sh the tenant's account (the dev
// funding path before `submit` -- the Control Plane never funds a tenant,
// ADR-044 Amendment 1 rule 5).
func TestAccountFromSeedPinsTheDerivation(t *testing.T) {
	cases := []struct {
		name string
		seed []byte
		want string
	}{
		{
			"seed 0x01..0x20 (the committed vector's seed)",
			[]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
			"79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
		},
		{
			"the all-zero seed",
			make([]byte, 32),
			"3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			account, err := AccountFromSeed(c.seed)
			if err != nil {
				t.Fatalf("AccountFromSeed: %v", err)
			}
			if got := hex.EncodeToString(account[:]); got != c.want {
				t.Fatalf("AccountFromSeed = %s, want %s", got, c.want)
			}
		})
	}
}

// A seed that is not 32 bytes is refused by name (the same ErrBadSeed
// NewClient has always returned -- the derivation now lives in one place).
func TestAccountFromSeedRefusesAWrongLength(t *testing.T) {
	for _, seed := range [][]byte{nil, {1}, make([]byte, 31), make([]byte, 33)} {
		if _, err := AccountFromSeed(seed); !errors.Is(err, ErrBadSeed) {
			t.Fatalf("AccountFromSeed(len=%d) error = %v, want ErrBadSeed", len(seed), err)
		}
	}
}

// --- the call encoding ----------------------------------------------------

func TestEncodeScheduleWorkloadCallGoldenBytes(t *testing.T) {
	// Hand-computed against the pallet's declared argument layout:
	// [19, 0] ++ hash(32) ++ profile ++ cpu(u32) ram(u64) storage(u64)
	// ++ compact(zone-len) zone ++ min_rep(u16) ++ requires_vm ++ duration(u32)
	// ++ spec_version(2) ++ compact(count) ++ count × 128.
	var specHash [32]byte
	specHash[0] = 0xab
	params := ScheduleParams{
		SpecHash:         specHash,
		Profile:          1,
		CPUMillicores:    1500,
		RAMMB:            512,
		StorageGB:        10,
		Zone:             "eu",
		MinReputationBps: 5000,
		RequiresVM:       false,
		DurationBlocks:   1000,
		DeliveryLocators: []string{"http://mb1.example"},
	}
	call, err := EncodeScheduleWorkloadCall(params)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"1300",                          // pallet 19, call 0
		"ab" + strings.Repeat("00", 31), // spec hash
		"01",                            // profile
		"dc050000",                      // cpu 1500 LE u32
		"0002000000000000",              // ram 512 LE u64
		"0a00000000000000",              // storage 10 LE u64
		"00",                            // gpu_count
		"086575",                        // compact(2) ++ "eu"
		"8813",                          // min_reputation 5000 LE u16
		"00",                            // requires_vm false
		"e8030000",                      // duration 1000 LE u32
		"02",                            // spec_version 2
		"04",                            // compact(1) locator
	}, "")
	// The locator: "http://mb1.example" (19 bytes) zero-padded to 128.
	padded := make([]byte, 128)
	copy(padded, "http://mb1.example")
	want += hex.EncodeToString(padded)
	if got := hex.EncodeToString(call); got != want {
		t.Fatalf("call encoding drifted:\ngot  %s\nwant %s", got, want)
	}
}

func TestEncodeScheduleWorkloadCallBounds(t *testing.T) {
	var specHash [32]byte
	base := ScheduleParams{SpecHash: specHash, DurationBlocks: 10}
	// Three locators: above ADR-045 §4's bound.
	base.DeliveryLocators = []string{"http://a", "http://b", "http://c"}
	if _, err := EncodeScheduleWorkloadCall(base); !errors.Is(err, ErrTooManyLocators) {
		t.Fatalf("three locators: got %v, want ErrTooManyLocators", err)
	}
	// A locator above 128 bytes.
	base.DeliveryLocators = []string{strings.Repeat("x", 129)}
	if _, err := EncodeScheduleWorkloadCall(base); err == nil {
		t.Fatal("a 129-byte locator must be refused")
	}
	// Exactly two locators of exactly 128 bytes: accepted.
	base.DeliveryLocators = []string{strings.Repeat("a", 128), strings.Repeat("b", 128)}
	if _, err := EncodeScheduleWorkloadCall(base); err != nil {
		t.Fatalf("two 128-byte locators must be accepted: %v", err)
	}
}

// --- the spec serialization ------------------------------------------------

func TestBuildSpecBytesIsSaltPlusPayload(t *testing.T) {
	salt := make([]byte, SaltLen)
	for i := range salt {
		salt[i] = byte(i)
	}
	// The workload id is a UUID: #319's contract -- the spec build refuses
	// any other form (the Agent executor's deploy gate would too).
	inputs := SpecInputs{
		WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8",
		Image:      "docker.io/library/nginx:latest",
		CPUCores:   1.5,
		MemoryMB:   256,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
	}
	specBytes, err := BuildSpecBytes(inputs, salt)
	if err != nil {
		t.Fatal(err)
	}
	if len(specBytes) < SaltLen {
		t.Fatalf("spec too short: %d", len(specBytes))
	}
	if hex.EncodeToString(specBytes[:SaltLen]) != hex.EncodeToString(salt) {
		t.Fatal("the salt must prefix the spec bytes verbatim")
	}
	// The payload decodes as a DeployRequest carrying the inputs.
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(specBytes[SaltLen:], &request); err != nil {
		t.Fatal(err)
	}
	if request.WorkloadId != "67e55044-10b1-426f-9247-bb680e5fe0c8" || request.Image != "docker.io/library/nginx:latest" {
		t.Fatalf("payload mismatch: %+v", &request)
	}
	if request.Limits == nil || request.Limits.CpuCores != 1.5 || request.Limits.MemoryMb != 256 {
		t.Fatalf("limits mismatch: %+v", request.Limits)
	}
	// The chain-sourced fields are deliberately empty (the Agent fills them).
	if request.LeaseId != "" || request.LeaseEnd != nil || len(request.SchedulingBlockHash) != 0 {
		t.Fatal("lease-sourced fields must be empty in the tenant's spec")
	}
	// Deterministic with the same salt (the idempotency contract: the SAME
	// bytes are the SAME request -- ADR-038 §2).
	again, err := BuildSpecBytes(inputs, salt)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(again) != hex.EncodeToString(specBytes) {
		t.Fatal("the same inputs + salt must produce the same bytes")
	}
	// A wrong-length salt is refused; an empty salt is generated.
	if _, err := BuildSpecBytes(inputs, make([]byte, 31)); err == nil {
		t.Fatal("a 31-byte salt must be refused")
	}
	generated, err := BuildSpecBytes(inputs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(generated) < SaltLen {
		t.Fatal("a generated salt must still prefix 32 bytes")
	}
}

func TestSpecHashIsTheV2Formula(t *testing.T) {
	// The formula, recomputed independently here (the committed vectors file
	// pins it cross-language; this pins THIS package's wiring to it).
	// salt(32) || a valid proto payload (field 1, "x"): no must-understand field, so v2.
	specBytes := append(make([]byte, SaltLen), 0x0a, 0x01, 'x')
	hash := mustSpecHash(t, specBytes)
	h := sha256.New()
	h.Write([]byte("openinfra-spec-v2\x00"))
	h.Write(specBytes)
	var want [32]byte
	copy(want[:], h.Sum(nil))
	if hash != want {
		t.Fatalf("SpecHash drifted from the v2 formula:\ngot  %x\nwant %x", hash, want)
	}
}

// --- the workload-id UUID contract (#319) ------------------------------------

func TestValidateWorkloadIDAcceptsTheContractForms(t *testing.T) {
	// The forms google/uuid's Parse accepts -- the contract internal/
	// workloadapi enforces and the Agent executor's Uuid::parse_str matches
	// (both gates are case-insensitive and enforce NO version): hyphenated,
	// simple, urn:uuid:, braced; v4 and v1 alike.
	cases := []string{
		"67e55044-10b1-426f-9247-bb680e5fe0c8", // hyphenated v4 (uuidgen's shape)
		"67E55044-10B1-426F-9247-BB680E5FE0C8", // the same, uppercased
		"67e5504410b1426f9247bb680e5fe0c8",     // simple (no hyphens)
		"urn:uuid:67e55044-10b1-426f-9247-bb680e5fe0c8",
		"{67e55044-10b1-426f-9247-bb680e5fe0c8}",
		"67e55044-10b1-126f-9247-bb680e5fe0c8", // v1: the contract enforces no version
	}
	for _, id := range cases {
		if err := ValidateWorkloadID(id); err != nil {
			t.Errorf("ValidateWorkloadID(%q) = %v, want accepted", id, err)
		}
	}
}

func TestValidateWorkloadIDRefusesNonUUIDs(t *testing.T) {
	cases := []string{
		"e2e-70-row1", // #281's fresh-stack id: human-readable, never a UUID
		"",
		"wl-1",
		"67e55044-10b1-426f-9247-bb680e5fe0c",   // 35 chars
		"67e55044-10b1-426f-9247-bb680e5fe0c88", // 37 chars
		"67e55044-10b1-426f-9247-bb680e5fe0cG",  // non-hex character
		"67e55044-10b1-426f-9247-bb680e5fe0c8 ", // trailing space
	}
	for _, id := range cases {
		err := ValidateWorkloadID(id)
		if !errors.Is(err, ErrWorkloadIDNotUUID) {
			t.Errorf("ValidateWorkloadID(%q) = %v, want ErrWorkloadIDNotUUID", id, err)
			continue
		}
		if id != "" && !strings.Contains(err.Error(), id) {
			t.Errorf("the refusal must name the value it got: %v", err)
		}
	}
}

func TestBuildSpecBytesRefusesANonUUIDWorkloadID(t *testing.T) {
	// #319: the spec build refuses a non-UUID workload id by name -- the
	// refusal names the contract and the value it got.
	_, err := BuildSpecBytes(SpecInputs{
		WorkloadID: "e2e-70-row1",
		Image:      "docker.io/library/busybox:1.36",
	}, nil)
	if !errors.Is(err, ErrWorkloadIDNotUUID) {
		t.Fatalf("a non-UUID workload_id must refuse with ErrWorkloadIDNotUUID: %v", err)
	}
	if !strings.Contains(err.Error(), "e2e-70-row1") {
		t.Fatalf("the refusal must name the value it got: %v", err)
	}
}

// --- the chain reads + the full flow over a fake chain + fake mailboxes ----

// fakeChain is a minimal JSON-RPC double: finalized head, runtime version,
// genesis, storage reads, submission recording. methods records every RPC
// method seen (the refusal tests assert which steps -- signing, submitting
// -- the flow reached before refusing).
type fakeChain struct {
	mu          sync.Mutex
	storage     map[string][]byte
	submitted   []string
	methods     []string
	pool        uint64 // the pool's next index for the account
	free        uint64 // the free balance of every account without a storage entry of its own
	expectSS58  string // the only account system_accountNextIndex accepts
	specVersion uint32
	txVersion   uint32
	genesis     [32]byte
	// onSubmit, when set, applies a submitted extrinsic's effect to storage.
	onSubmit func(*fakeChain)
	// blockEvents, when set, is the System.Events of block 100, which then holds every submitted extrinsic.
	blockEvents []byte
	// onBlockRead, when set, applies what the chain finalized just before the block is read.
	onBlockRead func(*fakeChain)
}

// systemEventsKey is System.Events' storage key.
const systemEventsKey = "0x26aa394eea5630e07c48ae0c9558cef780d41e5e16056765bc8461851072c9d7"

// accountPrefix starts the storage key of every System.Account entry.
const accountPrefix = "0x26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9"

func newFakeChain() *fakeChain {
	return &fakeChain{
		storage:     map[string][]byte{},
		free:        10_000,
		specVersion: SupportedSpecVersion,
		txVersion:   SupportedTransactionVersion,
	}
}

func (f *fakeChain) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
			ID     any               `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.methods = append(f.methods, request.Method)
		f.mu.Unlock()
		var result any
		switch request.Method {
		case "chain_getFinalizedHead":
			result = "0x" + strings.Repeat("07", 32)
		case "system_accountNextIndex":
			// A node takes the account in SS58 form and refuses anything else.
			var account string
			_ = json.Unmarshal(request.Params[0], &account)
			f.mu.Lock()
			expect := f.expectSS58
			f.mu.Unlock()
			// With no expected account, any prefix-42 address (base58, starts with 5) passes.
			ok := account == expect || (expect == "" && len(account) >= 47 && strings.HasPrefix(account, "5"))
			if !ok {
				http.Error(w, "Base 58 requirement is violated", http.StatusInternalServerError)
				return
			}
			result = f.pool
		case "chain_getHeader":
			// The mortal-era anchor read (SignAndSubmit -> FinalizedEraAnchor):
			// the header AT the finalized head, its number setting the era's
			// phase. A fixed number is enough for the fake chain's flows --
			// the era only needs a stable, parseable anchor.
			result = map[string]any{
				"parentHash":     "0x" + strings.Repeat("07", 32),
				"number":         "0x64",
				"stateRoot":      "0x" + strings.Repeat("07", 32),
				"extrinsicsRoot": "0x" + strings.Repeat("07", 32),
			}
		case "state_getRuntimeVersion":
			result = map[string]any{
				"specVersion":        f.specVersion,
				"transactionVersion": f.txVersion,
			}
		case "chain_getBlockHash":
			var number uint64
			_ = json.Unmarshal(request.Params[0], &number)
			if number == 0 {
				result = "0x" + hex.EncodeToString(f.genesis[:])
			} else {
				result = "0x" + strings.Repeat("07", 32)
			}
		case "state_getStorage":
			var key string
			_ = json.Unmarshal(request.Params[0], &key)
			f.mu.Lock()
			value, ok := f.storage[key]
			if key == systemEventsKey && f.blockEvents != nil {
				value, ok = f.blockEvents, true
			}
			if !ok && strings.HasPrefix(key, accountPrefix) {
				value, ok = binary.LittleEndian.AppendUint64(make([]byte, 16), f.free), true
			}
			f.mu.Unlock()
			if !ok {
				result = nil
			} else {
				result = "0x" + hex.EncodeToString(value)
			}
		case "author_submitExtrinsic":
			var extrinsic string
			_ = json.Unmarshal(request.Params[0], &extrinsic)
			f.mu.Lock()
			f.submitted = append(f.submitted, extrinsic)
			if f.onSubmit != nil {
				f.onSubmit(f)
			}
			inBlock := f.blockEvents != nil
			f.mu.Unlock()
			result = "0x" + strings.Repeat("11", 32)
			if inBlock {
				raw, _ := hex.DecodeString(strings.TrimPrefix(extrinsic, "0x"))
				hash := blake2b.Sum256(raw)
				result = "0x" + hex.EncodeToString(hash[:])
			}
		case "chain_getBlock":
			f.mu.Lock()
			extrinsics := append([]string{}, f.submitted...)
			inBlock := f.blockEvents != nil
			if f.onBlockRead != nil {
				f.onBlockRead(f)
			}
			f.mu.Unlock()
			if !inBlock {
				http.Error(w, "unsupported method "+request.Method, http.StatusBadRequest)
				return
			}
			result = map[string]any{"block": map[string]any{
				"header": map[string]any{"number": "0x64"}, "extrinsics": extrinsics}}
		default:
			http.Error(w, "unsupported method "+request.Method, http.StatusBadRequest)
			return
		}
		response, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}
}

func TestFlowEndToEndOverFakeChainAndFakeMailboxes(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain()
	for i := range chain.genesis {
		chain.genesis[i] = 0xcc
	}
	chainServer := httptest.NewServer(chain.handler())
	defer chainServer.Close()

	// The tenant's key + account.
	var seed [32]byte
	for i := range seed {
		seed[i] = 0x42
	}
	client, err := NewClient(chainServer.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}

	// The provider's published X-Wing key (a real one: the flow seals to it
	// and the test opens the result -- the whole construction, real).
	providerPublic, providerPrivate, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var provider [32]byte
	provider[0] = 0x99

	// The fake mailbox: records every PUT (method + path + body hex + the
	// consumer signature header -- ADR-045 Amendment 1: every PUT must
	// carry it).
	var mailboxHits []string
	var mailboxSignatures []string
	var mailboxMu sync.Mutex
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mailboxMu.Lock()
		mailboxHits = append(mailboxHits, r.Method+" "+r.URL.Path+"|"+hex.EncodeToString(body))
		mailboxSignatures = append(mailboxSignatures, r.Header.Get(envelopesig.SignatureHeader))
		mailboxMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer mailbox.Close()

	// The fixed salt + the spec the flow will build (the test computes the
	// same hash to plant the decision).
	salt := make([]byte, SaltLen)
	for i := range salt {
		salt[i] = 0x5a
	}
	specBytes, err := BuildSpecBytes(SpecInputs{
		WorkloadID: "e2e00000-0000-4000-8000-000000000001",
		Image:      "docker.io/library/busybox:1.36",
		CPUCores:   0.5,
		MemoryMB:   128,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
	}, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)

	// Plant the chain state: the provider's key, the scheduling decision,
	// and the lease (all exist by the time the flow reads them).
	chain.mu.Lock()
	chain.storage[blockchainbridge.EncryptionKeysStorageKey(provider)] = providerPublic.Bytes()
	account := client.Account()
	decision := make([]byte, 40)
	binary.LittleEndian.PutUint64(decision[:8], 4294967305)
	copy(decision[8:], account[:])
	chain.onSubmit = func(f *fakeChain) {
		f.storage[blockchainbridge.MapStorageKey("Scheduling", "ScheduledWorkloads", specHash[:])] = decision
	}
	lease := make([]byte, 105)
	copy(lease[:32], provider[:])
	copy(lease[32:64], account[:])
	copy(lease[64:96], specHash[:])
	binary.LittleEndian.PutUint32(lease[96:100], 100) // start
	binary.LittleEndian.PutUint32(lease[100:104], 5100)
	lease[104] = 0 // Created
	chain.storage[blockchainbridge.LeaseStorageKey(4294967305)] = lease
	chain.mu.Unlock()

	result, err := Submit(ctx, client, SubmitOptions{
		Spec: SpecInputs{
			WorkloadID: "e2e00000-0000-4000-8000-000000000001",
			Image:      "docker.io/library/busybox:1.36",
			CPUCores:   0.5,
			MemoryMB:   128,
			Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
		},
		Salt: salt,
		Params: ScheduleParams{
			Profile:          1,
			CPUMillicores:    500,
			RAMMB:            128,
			StorageGB:        1,
			DurationBlocks:   5000,
			DeliveryLocators: []string{mailbox.URL},
		},
		WaitTimeout:  5 * time.Second,
		PollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if result.LeaseID != 4294967305 {
		t.Fatalf("lease id: got %d", result.LeaseID)
	}
	if result.Provider != provider {
		t.Fatal("the provider must be the lease's")
	}
	if !result.DeliveryComplete() {
		t.Fatalf("delivery incomplete: %+v", result.Locators)
	}
	mailboxMu.Lock()
	hits := len(mailboxHits)
	hit := ""
	signatureHeader := ""
	if hits > 0 {
		hit = mailboxHits[0]
		signatureHeader = mailboxSignatures[0]
	}
	mailboxMu.Unlock()
	if hits != 1 || !strings.HasPrefix(hit, "PUT /envelopes/4294967305|") {
		t.Fatalf("the mailbox must receive exactly one PUT for the lease: %+v", mailboxHits)
	}
	if signatureHeader == "" {
		t.Fatal("the PUT must carry the consumer signature (ADR-045 Amendment 1: consumer-signed only)")
	}

	// The envelope the mailbox received opens with the provider's key under
	// the bound info, and its plaintext is the exact spec bytes (the whole
	// point of the flow).
	sentEnvelope, err := hex.DecodeString(strings.TrimPrefix(hit, "PUT /envelopes/4294967305|"))
	if err != nil {
		t.Fatal(err)
	}
	// Amendment 1's verification, end to end on the tenant's own output: the
	// header is the wire shape, and it verifies against the lease's consumer
	// (this client's account -- the flow checked the decision names it) over
	// the delivered envelope's digest.
	wireSignature, err := hex.DecodeString(signatureHeader)
	if err != nil {
		t.Fatalf("the signature header is not hex: %v", err)
	}
	if !envelopesig.Verify(chain.genesis, result.LeaseID, sentEnvelope, account, wireSignature) {
		t.Fatal("the delivered PUT's signature must verify against the lease's consumer")
	}
	if len(wireSignature) != envelopesig.SignatureLen || wireSignature[0] != 0 {
		t.Fatalf("the signature must be the Ed25519 wire shape (%d bytes, tag 0), got %d bytes tag %d",
			envelopesig.SignatureLen, len(wireSignature), wireSignature[0])
	}
	info := hybridkem.EnvelopeInfo(chain.genesis, result.LeaseID)
	plaintext, err := hybridkem.Open(providerPrivate, info, sentEnvelope)
	if err != nil {
		t.Fatalf("the delivered envelope must open with the provider's key: %v", err)
	}
	if hex.EncodeToString(plaintext) != hex.EncodeToString(specBytes) {
		t.Fatal("the delivered plaintext must be the exact committed spec bytes")
	}
	if mustSpecHash(t, plaintext) != result.SpecHash {
		t.Fatal("the delivered spec's hash must be the committed one")
	}
	// The extrinsic was submitted (exactly one).
	chain.mu.Lock()
	submitted := len(chain.submitted)
	chain.mu.Unlock()
	if submitted != 1 {
		t.Fatalf("exactly one extrinsic must be submitted, got %d", submitted)
	}
}

func TestFlowRefusesAMismatchedLeaseHash(t *testing.T) {
	// The AC's "mismatched spec refused" at the TENANT side: if the
	// finalized lease's resource_hash is not the committed spec hash, the
	// flow refuses before sealing/delivering (never delivers a spec the
	// chain did not commit to).
	ctx := context.Background()
	chain := newFakeChain()
	chainServer := httptest.NewServer(chain.handler())
	defer chainServer.Close()

	var seed [32]byte
	seed[0] = 0x43
	client, err := NewClient(chainServer.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	var provider [32]byte
	provider[0] = 0x99
	providerPublic, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	salt := make([]byte, SaltLen)
	specBytes, err := BuildSpecBytes(SpecInputs{
		WorkloadID: "e2e00000-0000-4000-8000-000000000002",
		Image:      "busybox:1.36",
		CPUCores:   0.5,
		MemoryMB:   128,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
	}, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)
	wrongHash := specHash
	wrongHash[0] ^= 0xff

	chain.mu.Lock()
	chain.storage[blockchainbridge.EncryptionKeysStorageKey(provider)] = providerPublic.Bytes()
	account := client.Account()
	decision := make([]byte, 40)
	binary.LittleEndian.PutUint64(decision[:8], 7)
	copy(decision[8:], account[:])
	chain.storage[blockchainbridge.MapStorageKey("Scheduling", "ScheduledWorkloads", specHash[:])] = decision
	lease := make([]byte, 105)
	copy(lease[:32], provider[:])
	copy(lease[64:96], wrongHash[:]) // <-- the mismatch
	binary.LittleEndian.PutUint32(lease[100:104], 5100)
	lease[104] = 1 // Active
	chain.storage[blockchainbridge.LeaseStorageKey(7)] = lease
	chain.mu.Unlock()

	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the mailbox must not receive a PUT for a mismatched lease")
	}))
	defer mailbox.Close()

	_, err = Submit(ctx, client, SubmitOptions{
		Spec: SpecInputs{
			WorkloadID: "e2e00000-0000-4000-8000-000000000002",
			Image:      "busybox:1.36",
			CPUCores:   0.5,
			MemoryMB:   128,
			Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
		},
		Salt: salt,
		Params: ScheduleParams{
			CPUMillicores:    500,
			RAMMB:            128,
			StorageGB:        1,
			DurationBlocks:   5000,
			DeliveryLocators: []string{mailbox.URL},
		},
		WaitTimeout:  2 * time.Second,
		PollInterval: 10 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("a mismatched lease hash must refuse the flow")
	}
	if !strings.Contains(err.Error(), "resource_hash") {
		t.Fatalf("the refusal must name the mismatch: %v", err)
	}
}

func TestFlowRefusesAProviderWithoutAnEncryptionKey(t *testing.T) {
	// ADR-045 §3: a provider without a published key is not eligible for v2
	// workloads -- the flow fails loudly (the chain would also refuse to
	// select it, but the tenant's read is the first gate).
	ctx := context.Background()
	chain := newFakeChain()
	chainServer := httptest.NewServer(chain.handler())
	defer chainServer.Close()

	var seed [32]byte
	seed[0] = 0x44
	client, err := NewClient(chainServer.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	var provider [32]byte
	provider[0] = 0x99
	// NO encryption key planted.

	salt := make([]byte, SaltLen)
	specBytes, err := BuildSpecBytes(SpecInputs{
		WorkloadID: "e2e00000-0000-4000-8000-000000000003",
		Image:      "busybox:1.36",
		CPUCores:   0.5,
		MemoryMB:   128,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
	}, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)

	chain.mu.Lock()
	account := client.Account()
	decision := make([]byte, 40)
	binary.LittleEndian.PutUint64(decision[:8], 8)
	copy(decision[8:], account[:])
	chain.storage[blockchainbridge.MapStorageKey("Scheduling", "ScheduledWorkloads", specHash[:])] = decision
	lease := make([]byte, 105)
	copy(lease[:32], provider[:])
	copy(lease[64:96], specHash[:])
	binary.LittleEndian.PutUint32(lease[100:104], 5100)
	lease[104] = 1
	chain.storage[blockchainbridge.LeaseStorageKey(8)] = lease
	chain.mu.Unlock()

	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the mailbox must not receive a PUT without a provider key")
	}))
	defer mailbox.Close()

	_, err = Submit(ctx, client, SubmitOptions{
		Spec: SpecInputs{
			WorkloadID: "e2e00000-0000-4000-8000-000000000003",
			Image:      "busybox:1.36",
			CPUCores:   0.5,
			MemoryMB:   128,
			Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
		},
		Salt: salt,
		Params: ScheduleParams{
			CPUMillicores: 500, RAMMB: 128, StorageGB: 1, DurationBlocks: 5000,
			DeliveryLocators: []string{mailbox.URL},
		},
		WaitTimeout:  2 * time.Second,
		PollInterval: 10 * time.Millisecond,
	})
	if !errors.Is(err, ErrNoEncryptionKey) {
		t.Fatalf("a provider without an encryption key must refuse with ErrNoEncryptionKey: %v", err)
	}
}

func TestFlowRefusesAWrongRuntimeVersion(t *testing.T) {
	// The exact-match posture: a chain whose runtime is not the pinned pair
	// is refused before anything is signed (the call vocabulary differs).
	ctx := context.Background()
	chain := newFakeChain()
	chain.specVersion = SupportedSpecVersion + 1
	chainServer := httptest.NewServer(chain.handler())
	defer chainServer.Close()

	var seed [32]byte
	client, err := NewClient(chainServer.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Submit(ctx, client, SubmitOptions{
		Spec:   SpecInputs{WorkloadID: "e2e00000-0000-4000-8000-000000000004", Image: "busybox:1.36", CPUCores: 0.5, MemoryMB: 128},
		Params: ScheduleParams{DurationBlocks: 10, DeliveryLocators: []string{"http://mb"}},
	})
	if !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("a bumped runtime must refuse: %v", err)
	}
}

func TestSubmitRefusesANonUUIDWorkloadIDBeforeSigning(t *testing.T) {
	// #319's core assertion: a non-UUID workload id is refused BEFORE
	// schedule_workload is signed or submitted -- zero extrinsics reach the
	// chain, the signing step never starts (the mortal-era anchor read is
	// the first thing SignAndSubmit does; chain_getHeader never arrives),
	// and the refusal is the named UUID one -- never a signature error.
	ctx := context.Background()
	chain := newFakeChain()
	chainServer := httptest.NewServer(chain.handler())
	defer chainServer.Close()

	var seed [32]byte
	seed[0] = 0x45
	client, err := NewClient(chainServer.URL, seed[:], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}

	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the mailbox must not receive a PUT for a non-UUID workload id")
	}))
	defer mailbox.Close()

	_, err = Submit(ctx, client, SubmitOptions{
		Spec: SpecInputs{
			WorkloadID: "e2e-70-row1",
			Image:      "docker.io/library/busybox:1.36",
			CPUCores:   0.5,
			MemoryMB:   128,
			Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
		},
		Salt: make([]byte, SaltLen),
		Params: ScheduleParams{
			CPUMillicores: 500, RAMMB: 128, StorageGB: 1, DurationBlocks: 5000,
			DeliveryLocators: []string{mailbox.URL},
		},
		WaitTimeout:  2 * time.Second,
		PollInterval: 10 * time.Millisecond,
	})
	if !errors.Is(err, ErrWorkloadIDNotUUID) {
		t.Fatalf("a non-UUID workload id must refuse with ErrWorkloadIDNotUUID before signing: %v", err)
	}

	chain.mu.Lock()
	submitted := len(chain.submitted)
	methods := append([]string{}, chain.methods...)
	chain.mu.Unlock()
	if submitted != 0 {
		t.Fatalf("zero extrinsics must be submitted, got %d", submitted)
	}
	sawVersionRead := false
	for _, method := range methods {
		switch method {
		case "author_submitExtrinsic":
			t.Fatal("author_submitExtrinsic must never be called for a non-UUID workload id")
		case "chain_getHeader":
			// The mortal-era anchor read: the signing step never started.
			t.Fatal("the signing step must never start for a non-UUID workload id")
		case "state_getRuntimeVersion":
			sawVersionRead = true
		}
	}
	if !sawVersionRead {
		t.Fatal("the flow must have started (the runtime-version read) before refusing the id")
	}
}

func TestBuildSpecBytesCarriesTheGPUCountOnlyWhenAsked(t *testing.T) {
	salt := make([]byte, SaltLen)
	inputs := SpecInputs{
		WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8",
		Image:      "docker.io/library/nginx:latest",
		CPUCores:   1,
		MemoryMB:   256,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
	}
	without, err := BuildSpecBytes(inputs, salt)
	if err != nil {
		t.Fatal(err)
	}
	inputs.GPUCount = 2
	with, err := BuildSpecBytes(inputs, salt)
	if err != nil {
		t.Fatal(err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(with[SaltLen:], &request); err != nil {
		t.Fatal(err)
	}
	if got := request.GetLimits().GetGpuCount(); got != 2 {
		t.Fatalf("gpu_count = %d, want 2", got)
	}
	// Asking for no GPU must not change what was committed before.
	if len(with) <= len(without) {
		t.Fatalf("the GPU spec (%d bytes) should extend the plain one (%d)", len(with), len(without))
	}
	for _, bad := range []int32{-1, MaxGPUsPerWorkload + 1} {
		inputs.GPUCount = bad
		if _, err := BuildSpecBytes(inputs, salt); err == nil {
			t.Fatalf("a GPU count of %d must be refused", bad)
		}
	}
}

// mustSpecHash is SpecHash for tests: a spec that does not scan fails the test.
func mustSpecHash(t testing.TB, specBytes []byte) [32]byte {
	t.Helper()
	h, err := SpecHash(specBytes)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// The nonce comes from the pool (system_accountNextIndex), not from the finalized
// account storage: a transaction still pending must count toward the next nonce.
func TestAccountNonceIsThePoolsNextIndexNotTheFinalizedOne(t *testing.T) {
	chain := newFakeChain()
	chain.pool = 7 // one transaction pending; the finalized account is absent (nonce 0)
	server := httptest.NewServer(chain.handler())
	t.Cleanup(server.Close)
	client, err := NewClient(server.URL, make([]byte, 32), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	chain.mu.Lock()
	chain.expectSS58 = SS58Address(client.account)
	chain.mu.Unlock()

	nonce, err := client.AccountNonce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if nonce != 7 {
		t.Fatalf("AccountNonce = %d, want the pool's 7", nonce)
	}
	for _, m := range chain.methods {
		if m == "state_getStorage" {
			t.Fatal("the nonce must not be read from finalized storage")
		}
	}
}
