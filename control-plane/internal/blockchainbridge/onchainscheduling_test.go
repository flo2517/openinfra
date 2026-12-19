package blockchainbridge

// Issue #281's test surface for the OnChainSchedulingEnabled flip: the
// encoding's golden vectors, the call/pallet indices pinned against the
// committed runtime-metadata fixtures (the owner's "call encoding pinned
// against the runtime golden fixtures") AND against the runtime source
// (the specversion_drift_test.go idiom -- a renumbering fails here before
// it can fail a live dispatch), the storage-key derivation, the dev-chain
// guard, and the read-back / idempotence / finalization-wait behavior
// against a stateful mock chain (the bondTestChain httptest discipline).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

// --- the encoding's golden vectors -----------------------------------------

// TestEncodeSetOnChainSchedulingCallGoldenVectors pins the exact bytes:
// pallet 19 (Scheduling), call 3 (set_on_chain_scheduling), then the
// single bool argument as one SCALE byte. The sudo wrap has NO length
// prefix -- Box<RuntimeCall> is parity-scale-codec's WrapperTypeEncode,
// encoded transparently -- the same wrap every other sudo-wrapped submit
// site in this package produces ([sudoPalletIndex, sudoCallIndex] ++
// inner).
func TestEncodeSetOnChainSchedulingCallGoldenVectors(t *testing.T) {
	cases := []struct {
		enabled bool
		inner   string
		wrapped string
	}{
		{true, "130301", "0200130301"},
		{false, "130300", "0200130300"},
	}
	for _, c := range cases {
		got := encodeSetOnChainSchedulingCall(c.enabled)
		if hex.EncodeToString(got) != c.inner {
			t.Errorf("encodeSetOnChainSchedulingCall(%t) = %x, want %s", c.enabled, got, c.inner)
		}
		wrapped := append([]byte{sudoPalletIndex, sudoCallIndex}, got...)
		if hex.EncodeToString(wrapped) != c.wrapped {
			t.Errorf("sudo wrap of encodeSetOnChainSchedulingCall(%t) = %x, want %s", c.enabled, wrapped, c.wrapped)
		}
	}
}

// TestOnChainSchedulingEnabledStorageKeyGoldenVector pins the full
// StorageValue key: twox128("Scheduling") (the vector
// TestTwox128MatchesTheRustCodecVectors already pins) ++
// twox128("OnChainSchedulingEnabled"), 32 bytes with NO map tail.
func TestOnChainSchedulingEnabledStorageKeyGoldenVector(t *testing.T) {
	want := "0x4214f4b7aac0525ecca0973cf29156d432acdcf8dafb28230dffcab5bf45da9b"
	got := onChainSchedulingEnabledStorageKey()
	if got != want {
		t.Fatalf("onChainSchedulingEnabledStorageKey() = %s, want %s", got, want)
	}
	if len(got) != 66 { // "0x" + 32 bytes
		t.Fatalf("storage key is %d chars, want 66 (a fixed 32-byte prefix, no map tail)", len(got))
	}
}

// --- the indices pinned against the runtime-metadata fixtures ---------------

// schedulingTestVariant is one recorded Variant type def entry: the call
// enums' variant names and their discriminators (= the call indices).
type schedulingTestVariant struct {
	name  string
	index byte
}

// TestSchedulingCallIndicesMatchTheRuntimeMetadataFixtures parses the
// committed real-runtime metadata blobs (testdata/metadata-v14/15/16.bin
// -- the same fixtures networkvalidatorround_test.go pins RoundLength
// against) and asserts, from the runtime's OWN output:
//
//   - the pallet named "Scheduling" carries index 19
//     (schedulingPalletIndex), and
//   - its calls enum's "set_on_chain_scheduling" variant carries index 3
//     (setOnChainSchedulingCallIndex) -- the metadata records the raw
//     snake_case fn name as the variant name, confirmed against all three
//     fixtures.
//
// The walk mirrors roundLengthFromMetadata's (registry, then pallets);
// the registry walk RECORDS variant type defs instead of skipping them,
// because the pallet's calls field is a type id into that registry.
// Version-awareness rides the existing skip functions (v14/v15/v16
// layouts are NOT identical -- see networkvalidatorround.go's header).
func TestSchedulingCallIndicesMatchTheRuntimeMetadataFixtures(t *testing.T) {
	for _, fixture := range []struct {
		version uint32
		file    string
	}{
		{14, "metadata-v14.bin"},
		{15, "metadata-v15.bin"},
		{16, "metadata-v16.bin"},
	} {
		t.Run(fmt.Sprintf("v%d", fixture.version), func(t *testing.T) {
			blob, err := os.ReadFile(filepath.Join("testdata", fixture.file))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			// RuntimeMetadataPrefixed: 4-byte "meta" magic + 1-byte version.
			r := &metadataReader{data: blob}
			magic, err := r.exact(4)
			if err != nil || string(magic) != "meta" {
				t.Fatalf("fixture does not start with the metadata magic: %x (err %v)", magic, err)
			}
			embedded, err := r.u8()
			if err != nil {
				t.Fatalf("read fixture version byte: %v", err)
			}
			if uint32(embedded) != fixture.version {
				t.Fatalf("fixture %s is metadata v%d, not v%d", fixture.file, embedded, fixture.version)
			}
			palletIndex, callIndex, err := schedulingPalletFromMetadata(r, fixture.version)
			if err != nil {
				t.Fatalf("walk %s: %v", fixture.file, err)
			}
			if palletIndex != schedulingPalletIndex {
				t.Errorf("metadata pallet index for \"Scheduling\" = %d, want %d (schedulingPalletIndex)", palletIndex, schedulingPalletIndex)
			}
			if callIndex != setOnChainSchedulingCallIndex {
				t.Errorf("metadata call index for \"SetOnChainScheduling\" = %d, want %d (setOnChainSchedulingCallIndex)", callIndex, setOnChainSchedulingCallIndex)
			}
		})
	}
}

// schedulingPalletFromMetadata walks the payload (everything after the
// magic+version prefix) and returns the "Scheduling" pallet's index and
// its calls enum's "SetOnChainScheduling" variant index.
func schedulingPalletFromMetadata(r *metadataReader, version uint32) (byte, byte, error) {
	registry, err := recordSchedulingRegistry(r)
	if err != nil {
		return 0, 0, fmt.Errorf("record type registry: %w", err)
	}
	palletCount, err := r.compactU32()
	if err != nil {
		return 0, 0, fmt.Errorf("decode pallet count: %w", err)
	}
	for i := uint32(0); i < palletCount; i++ {
		name, err := r.str()
		if err != nil {
			return 0, 0, fmt.Errorf("decode pallet %d name: %w", i, err)
		}
		if name != "Scheduling" {
			if err := skipPalletMetadata(r, version); err != nil {
				return 0, 0, fmt.Errorf("skip pallet %q: %w", name, err)
			}
			continue
		}
		// The target pallet: read the calls type id, then skip the rest
		// up to the pallet index (PalletMetadata's encoded order: name,
		// storage, calls, event, constants, error, [v16: associated_types
		// + view_functions], index, [v15+: docs], [v16: deprecation]).
		if err := skipPalletStorageOption(r, version); err != nil {
			return 0, 0, fmt.Errorf("skip Scheduling storage: %w", err)
		}
		present, err := r.option()
		if err != nil {
			return 0, 0, fmt.Errorf("decode Scheduling calls option: %w", err)
		}
		if !present {
			return 0, 0, errors.New("the Scheduling pallet exposes no calls metadata")
		}
		callsTypeID, err := r.compactU32()
		if err != nil {
			return 0, 0, fmt.Errorf("decode Scheduling calls type id: %w", err)
		}
		if version >= 16 {
			if err := skipEnumDeprecationInfo(r); err != nil {
				return 0, 0, fmt.Errorf("skip Scheduling calls deprecation: %w", err)
			}
		}
		if err := skipPalletEventOption(r, version); err != nil {
			return 0, 0, fmt.Errorf("skip Scheduling event: %w", err)
		}
		if err := skipConstants(r, version); err != nil {
			return 0, 0, fmt.Errorf("skip Scheduling constants: %w", err)
		}
		if err := skipPalletErrorOption(r, version); err != nil {
			return 0, 0, fmt.Errorf("skip Scheduling error: %w", err)
		}
		if version >= 16 {
			if err := skipPalletAssociatedTypes(r); err != nil {
				return 0, 0, fmt.Errorf("skip Scheduling associated types: %w", err)
			}
			if err := skipPalletViewFunctions(r); err != nil {
				return 0, 0, fmt.Errorf("skip Scheduling view functions: %w", err)
			}
		}
		palletIndex, err := r.u8()
		if err != nil {
			return 0, 0, fmt.Errorf("decode Scheduling pallet index: %w", err)
		}
		variants, ok := registry[callsTypeID]
		if !ok {
			return 0, 0, fmt.Errorf("Scheduling calls type id %d is not a Variant type def in the registry", callsTypeID)
		}
		for _, variant := range variants {
			if variant.name == "set_on_chain_scheduling" {
				return palletIndex, variant.index, nil
			}
		}
		return 0, 0, fmt.Errorf("the Scheduling calls enum (type id %d) has no \"set_on_chain_scheduling\" variant (variants: %v)", callsTypeID, variants)
	}
	return 0, 0, errors.New(`no pallet named "Scheduling" in the metadata`)
}

// recordSchedulingRegistry walks the whole PortableRegistry recording
// every Variant type def's variants (name + index -- the call enums'
// discriminators). Non-variant entries are skipped with the same
// field-level skips skipPortableType uses.
func recordSchedulingRegistry(r *metadataReader) (map[uint32][]schedulingTestVariant, error) {
	count, err := r.compactU32()
	if err != nil {
		return nil, fmt.Errorf("decode registry entry count: %w", err)
	}
	registry := map[uint32][]schedulingTestVariant{}
	for i := uint32(0); i < count; i++ {
		id, err := r.compactU32()
		if err != nil {
			return nil, fmt.Errorf("decode registry entry %d id: %w", i, err)
		}
		variants, err := recordSchedulingType(r)
		if err != nil {
			return nil, fmt.Errorf("record registry entry %d (id %d): %w", i, id, err)
		}
		if variants != nil {
			registry[id] = variants
		}
	}
	return registry, nil
}

// recordSchedulingType walks one Type<PortableForm> (path, type_params,
// type_def, docs -- the same walk skipPortableType performs) and returns
// the variant list when the type def is a Variant (tag 1), nil otherwise.
func recordSchedulingType(r *metadataReader) ([]schedulingTestVariant, error) {
	if err := skipStringVec(r); err != nil { // path
		return nil, fmt.Errorf("skip path: %w", err)
	}
	paramCount, err := r.compactU32()
	if err != nil {
		return nil, fmt.Errorf("decode type parameter count: %w", err)
	}
	for i := uint32(0); i < paramCount; i++ {
		if _, err := r.str(); err != nil {
			return nil, fmt.Errorf("skip type parameter %d name: %w", i, err)
		}
		if err := skipTypeIdOption(r); err != nil {
			return nil, fmt.Errorf("skip type parameter %d type: %w", i, err)
		}
	}
	tag, err := r.u8()
	if err != nil {
		return nil, fmt.Errorf("decode type def tag: %w", err)
	}
	switch tag {
	case 0: // Composite { fields: Vec<Field> }
		fieldCount, err := r.compactU32()
		if err != nil {
			return nil, fmt.Errorf("decode field count: %w", err)
		}
		for i := uint32(0); i < fieldCount; i++ {
			if err := skipField(r); err != nil {
				return nil, fmt.Errorf("skip field %d: %w", i, err)
			}
		}
	case 1: // Variant { variants: Vec<Variant> } -- RECORD, don't skip.
		variantCount, err := r.compactU32()
		if err != nil {
			return nil, fmt.Errorf("decode variant count: %w", err)
		}
		variants := make([]schedulingTestVariant, 0, variantCount)
		for i := uint32(0); i < variantCount; i++ {
			name, err := r.str()
			if err != nil {
				return nil, fmt.Errorf("decode variant %d name: %w", i, err)
			}
			fieldCount, err := r.compactU32()
			if err != nil {
				return nil, fmt.Errorf("decode variant %d field count: %w", i, err)
			}
			for j := uint32(0); j < fieldCount; j++ {
				if err := skipField(r); err != nil {
					return nil, fmt.Errorf("skip variant %d field %d: %w", i, j, err)
				}
			}
			index, err := r.u8() // Variant.index
			if err != nil {
				return nil, fmt.Errorf("decode variant %d index: %w", i, err)
			}
			if err := skipStringVec(r); err != nil { // docs
				return nil, fmt.Errorf("skip variant %d docs: %w", i, err)
			}
			variants = append(variants, schedulingTestVariant{name: name, index: index})
		}
		if err := skipStringVec(r); err != nil { // type docs
			return nil, fmt.Errorf("skip type docs: %w", err)
		}
		return variants, nil
	case 2: // Sequence { type_param: TypeId }
		if _, err := r.compactU32(); err != nil {
			return nil, fmt.Errorf("skip sequence type: %w", err)
		}
	case 3: // Array { len: u32, type_param: TypeId }
		if _, err := r.u32(); err != nil {
			return nil, fmt.Errorf("skip array length: %w", err)
		}
		if _, err := r.compactU32(); err != nil {
			return nil, fmt.Errorf("skip array element type: %w", err)
		}
	case 4: // Tuple { fields: Vec<TypeId> }
		fieldCount, err := r.compactU32()
		if err != nil {
			return nil, fmt.Errorf("decode tuple field count: %w", err)
		}
		for i := uint32(0); i < fieldCount; i++ {
			if _, err := r.compactU32(); err != nil {
				return nil, fmt.Errorf("skip tuple field %d: %w", i, err)
			}
		}
	case 5: // Primitive
		if _, err := r.u8(); err != nil {
			return nil, fmt.Errorf("decode primitive tag: %w", err)
		}
	case 6: // Compact { type_param: TypeId }
		if _, err := r.compactU32(); err != nil {
			return nil, fmt.Errorf("skip compact type: %w", err)
		}
	case 7: // BitSequence
		if _, err := r.compactU32(); err != nil {
			return nil, fmt.Errorf("skip bit sequence store type: %w", err)
		}
		if _, err := r.compactU32(); err != nil {
			return nil, fmt.Errorf("skip bit sequence order type: %w", err)
		}
	default:
		return nil, fmt.Errorf("unknown type def tag %d", tag)
	}
	if err := skipStringVec(r); err != nil { // docs
		return nil, fmt.Errorf("skip type docs: %w", err)
	}
	return nil, nil
}

// --- the indices pinned against the runtime source (drift tests) ------------

// TestSetOnChainSchedulingIndicesMatchTheRuntimeSource is the
// specversion_drift_test.go idiom applied to the flip's three load-bearing
// facts, read from the files that define them (line scans, not a Rust
// parser -- they detect drift, nothing more):
//
//   - pallet-scheduling declares set_on_chain_scheduling with an explicit
//     #[pallet::call_index(3)] and an `enabled: bool` argument;
//   - the runtime pins Scheduling at pallet_index(19) and wires
//     SchedulingModeOrigin to frame_system::EnsureRoot (the sudo-wrap
//     requirement);
//   - the dev chain's sudo key comes from OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE
//     (chain_spec.rs), and the Compose stack mounts the BRIDGE's public
//     half there -- sudo key = bridge key on the dev stack.
func TestSetOnChainSchedulingIndicesMatchTheRuntimeSource(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")

	scheduling, err := os.ReadFile(filepath.Join(repoRoot, "blockchain", "pallets", "scheduling", "src", "lib.rs"))
	if err != nil {
		t.Fatalf("read pallet-scheduling source: %v", err)
	}
	schedulingLines := strings.Split(string(scheduling), "\n")
	fnLine := -1
	for i, line := range schedulingLines {
		if strings.Contains(line, "pub fn set_on_chain_scheduling(") {
			fnLine = i
			break
		}
	}
	if fnLine < 0 {
		t.Fatal("pallet-scheduling source has no `pub fn set_on_chain_scheduling(`")
	}
	if !strings.Contains(schedulingLines[fnLine], "enabled: bool") {
		t.Errorf("set_on_chain_scheduling's signature lost its `enabled: bool` argument: %q", schedulingLines[fnLine])
	}
	callIndexPattern := regexp.MustCompile(`#\[(?:pallet::)?call_index\((\d+)\)\]`)
	foundCallIndex := false
	for i := fnLine - 1; i >= fnLine-8 && i >= 0; i-- {
		match := callIndexPattern.FindStringSubmatch(schedulingLines[i])
		if match == nil {
			continue
		}
		foundCallIndex = true
		if match[1] != "3" {
			t.Errorf("set_on_chain_scheduling's #[pallet::call_index(%s)] no longer matches setOnChainSchedulingCallIndex = 3", match[1])
		}
		break
	}
	if !foundCallIndex {
		t.Error("set_on_chain_scheduling has no explicit #[pallet::call_index(...)] within 8 lines above it -- the index is no longer pinned by the pallet source")
	}

	runtimeLib, err := os.ReadFile(filepath.Join(repoRoot, "blockchain", "runtime", "src", "lib.rs"))
	if err != nil {
		t.Fatalf("read runtime source: %v", err)
	}
	runtimeLines := strings.Split(string(runtimeLib), "\n")
	schedulingTypeLine := -1
	for i, line := range runtimeLines {
		if strings.Contains(line, "pub type Scheduling = pallet_scheduling::Pallet<Runtime>;") {
			schedulingTypeLine = i
			break
		}
	}
	if schedulingTypeLine < 0 {
		t.Fatal("runtime source has no `pub type Scheduling = pallet_scheduling::Pallet<Runtime>;`")
	}
	palletIndexPattern := regexp.MustCompile(`#\[(?:runtime::)?pallet_index\((\d+)\)\]`)
	foundPalletIndex := false
	for i := schedulingTypeLine - 1; i >= schedulingTypeLine-8 && i >= 0; i-- {
		match := palletIndexPattern.FindStringSubmatch(runtimeLines[i])
		if match == nil {
			continue
		}
		foundPalletIndex = true
		if match[1] != "19" {
			t.Errorf("Scheduling's #[runtime::pallet_index(%s)] no longer matches schedulingPalletIndex = 19", match[1])
		}
		break
	}
	if !foundPalletIndex {
		t.Error("Scheduling has no explicit #[runtime::pallet_index(...)] within 8 lines above it -- the index is no longer pinned by the runtime source")
	}
	// ADR-049 stage B (issue #334): the origin is governance OR root for
	// the one-release rollback window, so the sudo wrap (RawOrigin::Root)
	// still satisfies it. Once the EnsureRoot arm is removed (the
	// release after), this tool must become a governance proposal --
	// this guard then fails on purpose.
	runtimeSrc := string(runtimeLib)
	rootStillAccepted := strings.Contains(runtimeSrc, "type SchedulingModeOrigin = frame_system::EnsureRoot<Self::AccountId>;") ||
		(strings.Contains(runtimeSrc, "type SchedulingModeOrigin = GovernanceOrRoot;") &&
			strings.Contains(runtimeSrc, "pub type GovernanceOrRoot = frame_support::traits::EitherOfDiverse<\n    frame_system::EnsureRoot<interface::AccountId>,"))
	if !rootStillAccepted {
		t.Error("SchedulingModeOrigin no longer accepts frame_system::EnsureRoot -- the sudo wrap (pallet-sudo dispatching with RawOrigin::Root) is no longer the right mechanism; re-verify before trusting this tool")
	}

	chainSpec, err := os.ReadFile(filepath.Join(repoRoot, "blockchain", "node", "src", "chain_spec.rs"))
	if err != nil {
		t.Fatalf("read chain_spec source: %v", err)
	}
	if !strings.Contains(string(chainSpec), "OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE") {
		t.Error("chain_spec.rs no longer reads the dev sudo key from OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE -- the sudo=bridge-key fact this tool relies on changed; re-verify")
	}
	if !strings.Contains(string(chainSpec), `"sudo": { "key": sudo_account`) {
		t.Error(`chain_spec.rs no longer assigns the sudo key from the same account it endows -- the sudo=bridge-key fact changed; re-verify`)
	}

	compose, err := os.ReadFile(filepath.Join(repoRoot, "deployments", "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	if !strings.Contains(string(compose), "OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE: /run/openinfra-chain/bridge-public.hex") {
		t.Error("docker-compose.yml no longer mounts the bridge's public half as the chain's sudo key -- the sudo=bridge-key fact changed; re-verify")
	}
}

// --- the dev-chain guard ----------------------------------------------------

func TestIsDevChainSpecName(t *testing.T) {
	for _, name := range []string{"OpenInfra Development", "OpenInfra Local Testnet"} {
		if !IsDevChainSpecName(name) {
			t.Errorf("IsDevChainSpecName(%q) = false, want true (a dev spec)", name)
		}
	}
	for _, name := range []string{"", "Polkadot", "OpenInfra Production", "openinfra-dev", "OpenInfra Development ", "Local Testnet"} {
		if IsDevChainSpecName(name) {
			t.Errorf("IsDevChainSpecName(%q) = true, want false (not a dev spec -- the guard must refuse it)", name)
		}
	}
}

// --- the mock chain: reads, idempotence, submit + verify, bounded failure ----

const (
	schedulingTestGenesisHash = "0x00000000000000000000000000000000000000000000000000000000000000aa"
	schedulingTestHeadHash    = "0x1111111111111111111111111111111111111111111111111111111111111111"
)

// schedulingTestChain is a stateful mock of the slice of Substrate RPC
// EnsureOnChainScheduling / ReadOnChainSchedulingEnabled exercise: the
// runtime version, genesis/finalized head reads, the flag's storage entry
// (System::Account absent => nonce 0), and extrinsic submission which can
// flip the flag on submit to stand in for finality.
type schedulingTestChain struct {
	t *testing.T

	mu sync.Mutex
	// flagValue nil => no storage entry (the ValueQuery default false);
	// otherwise the stored byte.
	flagValue *byte
	// landOnSubmit flips flagValue to the submitted call's bool as soon as
	// the extrinsic is submitted.
	landOnSubmit bool
	// rejectSubmissions makes author_submitExtrinsic fail (stands in for
	// the pool rejecting a stale nonce -- the bridge key's contention the
	// tool's retry loop exists for).
	rejectSubmissions bool

	submissions [][]byte
}

func (c *schedulingTestChain) recordLocked(raw []byte) error {
	c.submissions = append(c.submissions, raw)
	if c.rejectSubmissions {
		return fmt.Errorf("Invalid transaction: StaleNonce")
	}
	if c.landOnSubmit {
		enabled, err := decodeSchedulingTestCall(raw)
		if err != nil {
			return err
		}
		value := byte(0)
		if enabled {
			value = 1
		}
		c.flagValue = &value
	}
	return nil
}

func (c *schedulingTestChain) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			c.t.Fatalf("read request body: %v", err)
		}
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			c.t.Fatalf("decode request body: %v", err)
		}
		result, err := c.dispatch(req.Method, req.Params)
		if err != nil {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":%q}}`, req.ID, err.Error())
			return
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			c.t.Fatalf("marshal result: %v", err)
		}
		w.Header().Set("content-type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, encoded)
	}
}

func (c *schedulingTestChain) dispatch(method string, params []json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch method {
	case "state_getRuntimeVersion":
		return map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}, nil
	case "chain_getBlockHash":
		return schedulingTestGenesisHash, nil
	case "chain_getFinalizedHead":
		return schedulingTestHeadHash, nil
	case "chain_getHeader":
		return map[string]any{
			"parentHash":     schedulingTestGenesisHash,
			"number":         "0x2a",
			"stateRoot":      schedulingTestHeadHash,
			"extrinsicsRoot": schedulingTestHeadHash,
		}, nil
	case "state_getStorage":
		if len(params) != 2 {
			return nil, fmt.Errorf("state_getStorage expects 2 params, got %d", len(params))
		}
		var key string
		if err := json.Unmarshal(params[0], &key); err != nil {
			return nil, err
		}
		if key != onChainSchedulingEnabledStorageKey() {
			// System::Account (nonce) and anything else: absent => nonce 0.
			return nil, nil
		}
		if c.flagValue == nil {
			return nil, nil
		}
		return "0x" + hex.EncodeToString([]byte{*c.flagValue}), nil
	case "author_submitExtrinsic":
		if len(params) != 1 {
			return nil, fmt.Errorf("author_submitExtrinsic expects 1 param, got %d", len(params))
		}
		var encoded string
		if err := json.Unmarshal(params[0], &encoded); err != nil {
			return nil, err
		}
		raw, err := decodeHex(encoded)
		if err != nil {
			return nil, err
		}
		if err := c.recordLocked(raw); err != nil {
			return nil, err
		}
		hash := blake2b.Sum256(raw)
		return "0x" + hex.EncodeToString(hash[:]), nil
	default:
		return nil, fmt.Errorf("unexpected RPC method %q", method)
	}
}

// decodeSchedulingTestCall extracts the `enabled` bool from a submitted
// sudo-wrapped set_on_chain_scheduling extrinsic, failing on ANY shape
// other than exactly [sudoPalletIndex, sudoCallIndex, 19, 3, 0x00|0x01].
func decodeSchedulingTestCall(raw []byte) (bool, error) {
	_, lenOffset, err := decodeCompactUint(raw)
	if err != nil {
		return false, fmt.Errorf("decode extrinsic length prefix: %w", err)
	}
	body := raw[lenOffset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64 // version + signerType + account + sigType + signature
	if len(body) < fixedPrefix {
		return false, fmt.Errorf("extrinsic body shorter than its fixed-size prefix: %d bytes", len(body))
	}
	extra := body[fixedPrefix:]
	if len(extra) < 2 {
		return false, errors.New("extrinsic body has no extra field")
	}
	// MORTAL era: 2 bytes (the runtime refuses Immortal -- CheckMortalEra).
	afterEra := extra[2:]
	_, nonceLen, err := decodeCompactUint(afterEra)
	if err != nil {
		return false, fmt.Errorf("decode nonce from extra: %w", err)
	}
	_, tipLen, err := decodeCompactUint(afterEra[nonceLen:])
	if err != nil {
		return false, fmt.Errorf("decode tip from extra: %w", err)
	}
	call := body[fixedPrefix+2+nonceLen+tipLen:]
	want := []byte{sudoPalletIndex, sudoCallIndex, schedulingPalletIndex, setOnChainSchedulingCallIndex}
	if len(call) != len(want)+1 {
		return false, fmt.Errorf("call is %x, want the %d-byte sudo(set_on_chain_scheduling(bool)) shape", call, len(want)+1)
	}
	for i, b := range want {
		if call[i] != b {
			return false, fmt.Errorf("call is %x, want the %s-prefixed sudo(set_on_chain_scheduling(bool)) shape", call, hex.EncodeToString(want))
		}
	}
	switch call[len(want)] {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("set_on_chain_scheduling's argument is 0x%02x, not a SCALE bool", call[len(want)])
	}
}

func newSchedulingTestRegistrar(t *testing.T, chain *schedulingTestChain) *Registrar {
	t.Helper()
	server := httptest.NewServer(chain.handler())
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("configure RPC client: %v", err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	registrar := &Registrar{rpc: rpc, privateKey: privateKey, pollInterval: 5 * time.Millisecond}
	copy(registrar.account[:], privateKey.Public().(ed25519.PublicKey))
	return registrar
}

func TestReadOnChainSchedulingEnabledAbsentIsTheValueQueryDefault(t *testing.T) {
	chain := &schedulingTestChain{t: t} // flagValue nil: no storage entry
	registrar := newSchedulingTestRegistrar(t, chain)
	state, err := ReadOnChainSchedulingEnabled(context.Background(), registrar.rpc)
	if err != nil {
		t.Fatalf("read an absent flag: %v", err)
	}
	if state.Enabled || state.Present {
		t.Fatalf("absent flag = %+v, want {Enabled:false Present:false}", state)
	}
	if state.Head != schedulingTestHeadHash {
		t.Fatalf("read came from head %s, want the finalized head %s", state.Head, schedulingTestHeadHash)
	}
}

func TestReadOnChainSchedulingEnabledDecodesFinalizedValues(t *testing.T) {
	for _, c := range []struct {
		stored byte
		want   bool
	}{{0x01, true}, {0x00, false}} {
		value := c.stored
		chain := &schedulingTestChain{t: t, flagValue: &value}
		registrar := newSchedulingTestRegistrar(t, chain)
		state, err := ReadOnChainSchedulingEnabled(context.Background(), registrar.rpc)
		if err != nil {
			t.Fatalf("read flag 0x%02x: %v", c.stored, err)
		}
		if state.Enabled != c.want || !state.Present {
			t.Fatalf("flag 0x%02x = %+v, want Enabled:%t Present:true", c.stored, state, c.want)
		}
	}
}

func TestReadOnChainSchedulingEnabledRejectsNonBoolValues(t *testing.T) {
	for _, stored := range []byte{0x02, 0xff} {
		value := stored
		chain := &schedulingTestChain{t: t, flagValue: &value}
		registrar := newSchedulingTestRegistrar(t, chain)
		if _, err := ReadOnChainSchedulingEnabled(context.Background(), registrar.rpc); err == nil {
			t.Fatalf("flag 0x%02x was accepted -- a non-bool value must surface, never decode to a plausible false", stored)
		}
	}
}

func TestEnsureOnChainSchedulingIsANoOpWhenAlreadyInTheRequestedState(t *testing.T) {
	for _, c := range []struct {
		name   string
		stored byte
		enable bool
	}{
		{"already enabled", 0x01, true},
		{"already disabled", 0x00, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			value := c.stored
			chain := &schedulingTestChain{t: t, flagValue: &value, landOnSubmit: true}
			registrar := newSchedulingTestRegistrar(t, chain)
			already, verified, err := registrar.EnsureOnChainScheduling(context.Background(), c.enable)
			if err != nil {
				t.Fatalf("EnsureOnChainScheduling(%t): %v", c.enable, err)
			}
			if !already {
				t.Fatalf("alreadySet = false, want true (the finalized state already matched)")
			}
			if verified.Enabled != c.enable || !verified.Present {
				t.Fatalf("verified = %+v, want Enabled:%t Present:true", verified, c.enable)
			}
			chain.mu.Lock()
			defer chain.mu.Unlock()
			if len(chain.submissions) != 0 {
				t.Fatalf("expected no submissions for the already-%t state, got %d", c.enable, len(chain.submissions))
			}
		})
	}
}

func TestEnsureOnChainSchedulingSubmitsTheSudoWrappedCallAndVerifiesReadBack(t *testing.T) {
	for _, c := range []struct {
		name   string
		stored *byte
		enable bool
	}{
		{"off to on", nil, true},
		{"on to off", func() *byte { v := byte(0x01); return &v }(), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			chain := &schedulingTestChain{t: t, flagValue: c.stored, landOnSubmit: true}
			registrar := newSchedulingTestRegistrar(t, chain)
			already, verified, err := registrar.EnsureOnChainScheduling(context.Background(), c.enable)
			if err != nil {
				t.Fatalf("EnsureOnChainScheduling(%t): %v", c.enable, err)
			}
			if already {
				t.Fatal("alreadySet = true, want false (a submission was required)")
			}
			if verified.Enabled != c.enable || !verified.Present {
				t.Fatalf("verified = %+v, want Enabled:%t Present:true (the read-back IS the evidence)", verified, c.enable)
			}
			chain.mu.Lock()
			defer chain.mu.Unlock()
			if len(chain.submissions) != 1 {
				t.Fatalf("expected exactly 1 submission, got %d", len(chain.submissions))
			}
			enabled, err := decodeSchedulingTestCall(chain.submissions[0])
			if err != nil {
				t.Fatalf("the submitted extrinsic is not the expected sudo(set_on_chain_scheduling) shape: %v", err)
			}
			if enabled != c.enable {
				t.Fatalf("submitted set_on_chain_scheduling(%t), want %t", enabled, c.enable)
			}
		})
	}
}

func TestEnsureOnChainSchedulingFailsWhenTheFlagNeverLands(t *testing.T) {
	// The submission is accepted but the flag never changes (a dropped
	// extrinsic, a chain that will not include it): the bounded wait must
	// end in a loud error naming the actual finalized value -- never a
	// silent success.
	chain := &schedulingTestChain{t: t}
	registrar := newSchedulingTestRegistrar(t, chain)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err := registrar.EnsureOnChainScheduling(ctx, true)
	if err == nil {
		t.Fatal("EnsureOnChainScheduling succeeded although the flag never reached the requested state")
	}
	// Two error shapes are possible depending on where the deadline lands:
	// the wait loop's select (the clean "never reached" error naming the
	// stuck value) or an in-flight RPC read (context.DeadlineExceeded
	// wrapped by the RPC client). Both are the bounded failure this test
	// exists for -- what must NEVER happen is a nil error.
	if !strings.Contains(err.Error(), "never reached true") && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error is neither the stuck-value report nor the deadline itself: %v", err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 1 {
		t.Fatalf("expected the submission to have been made (then waited on), got %d", len(chain.submissions))
	}
}

func TestEnsureOnChainSchedulingSurfacesSubmissionRejection(t *testing.T) {
	// The pool rejects (the bridge key's nonce contention -- the #311
	// review's note): the error must surface for the caller's retry loop,
	// never be swallowed into a success.
	chain := &schedulingTestChain{t: t, rejectSubmissions: true}
	registrar := newSchedulingTestRegistrar(t, chain)
	_, _, err := registrar.EnsureOnChainScheduling(context.Background(), true)
	if err == nil {
		t.Fatal("EnsureOnChainScheduling succeeded although every submission was rejected")
	}
	if !strings.Contains(err.Error(), "submit sudo(Scheduling.set_on_chain_scheduling(true))") {
		t.Fatalf("error does not name the submit step: %v", err)
	}
}
