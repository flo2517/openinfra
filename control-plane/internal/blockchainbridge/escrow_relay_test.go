package blockchainbridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/blake2b"
)

// This file tests the settlement relay against a mock chain implementing
// just enough of the Substrate RPC surface + pallet-escrow's acceptance
// rules to drive the full lifecycle. The reorg scenarios use design §3.9
// / §4's two-independent-forks model (fork A includes, fork B wins
// without it), flagged there as a model, not a live reorg: no multi-node
// harness exists in this repo, and #183's pallet-side reorg testing set
// the precedent this follows.

// ---------------------------------------------------------------------------
// Mock chain
// ---------------------------------------------------------------------------

type mockBlock struct {
	hash       [32]byte
	parentHash [32]byte
	number     uint64
	timestamp  time.Time
	extrinsics [][]byte
}

type mockEscrow struct {
	lastSequence uint64
	state        byte
	applies      int
	rejects      int
}

type mockFork struct {
	blocks  []mockBlock
	escrows map[uint64]*mockEscrow
}

type mockChain struct {
	mu           sync.Mutex
	forks        map[string]*mockFork
	active       string
	finalized    map[string]uint64
	pending      [][]byte
	submissions  int
	failDispatch bool
	nonces       map[[32]byte]uint32
	genesisTime  time.Time
	server       *httptest.Server

	// hookMethod/hook stage a one-shot chain mutation to run inside the
	// next dispatch of hookMethod, before its response is produced (#259):
	// the hooked call answers from the post-mutation chain while every
	// earlier read observed the pre-mutation chain -- a deterministic way
	// to land a fork switch + finalization between two of the relay's
	// reads. armHook installs it; the hook runs with c.mu held and must
	// only use the *Locked helpers.
	hookMethod string
	hook       func(*mockChain)
}

func newMockChain(t *testing.T) *mockChain {
	t.Helper()
	chain := &mockChain{
		forks:       map[string]*mockFork{},
		active:      "A",
		finalized:   map[string]uint64{},
		nonces:      map[[32]byte]uint32{},
		genesisTime: time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second),
	}
	for _, name := range []string{"A", "B"} {
		chain.forks[name] = &mockFork{escrows: map[uint64]*mockEscrow{}}
		chain.forks[name].blocks = append(chain.forks[name].blocks, mockBlock{
			number:    0,
			timestamp: chain.genesisTime,
			hash:      mockBlockHash(0, [32]byte{}, nil),
		})
		chain.finalized[name] = 0
	}
	chain.server = httptest.NewServer(chain.handler())
	t.Cleanup(chain.server.Close)
	return chain
}

func mockBlockHash(number uint64, parent [32]byte, extrinsics [][]byte) [32]byte {
	seed := make([]byte, 0, 8+32+len(extrinsics)*32)
	seed = binary.LittleEndian.AppendUint64(seed, number)
	seed = append(seed, parent[:]...)
	for _, extrinsic := range extrinsics {
		digest := blake2b.Sum256(extrinsic)
		seed = append(seed, digest[:]...)
	}
	return blake2b.Sum256(seed)
}

func (c *mockChain) url() string { return c.server.URL }

func (c *mockChain) switchFork(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setActiveLocked(name)
}

// setActiveLocked is switchFork's lock-free core: the #259 hook ops run
// with dispatch's mutex already held.
func (c *mockChain) setActiveLocked(name string) { c.active = name }

// seal produces one block on the active fork containing every pending
// extrinsic, applying the mini-pallet's acceptance rules to the fork's
// escrow state. With failDispatch set, the block still contains the
// extrinsics (they ARE included) but dispatch "fails" -- the escrow state
// does not move -- which is how the bounded-attempt tests simulate a
// chain that includes but never accepts.
func (c *mockChain) seal() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sealLocked()
}

// sealLocked is seal's lock-free core: the #259 hook ops run with
// dispatch's mutex already held.
func (c *mockChain) sealLocked() uint64 {
	fork := c.forks[c.active]
	number := uint64(len(fork.blocks))
	timestamp := fork.blocks[len(fork.blocks)-1].timestamp.Add(time.Duration(auraSlotSeconds) * time.Second)
	parent := fork.blocks[len(fork.blocks)-1].hash
	extrinsics := c.pending
	if !c.failDispatch {
		for _, raw := range extrinsics {
			c.applyExtrinsic(fork, raw)
		}
	}
	for _, raw := range extrinsics {
		if account, ok := extrinsicSigner(raw); ok {
			c.nonces[account]++
		}
	}
	block := mockBlock{
		number:     number,
		parentHash: parent,
		timestamp:  timestamp,
		extrinsics: append([][]byte{}, extrinsics...),
	}
	block.hash = mockBlockHash(number, parent, extrinsics)
	fork.blocks = append(fork.blocks, block)
	c.pending = nil
	return number
}

func (c *mockChain) finalize(height uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finalizeLocked(height)
}

// finalizeLocked is finalize's lock-free core: the #259 hook ops run with
// dispatch's mutex already held.
func (c *mockChain) finalizeLocked(height uint64) {
	if height > c.finalized[c.active] {
		c.finalized[c.active] = height
	}
}

// advance seals n empty blocks on the active fork (moving the head -- and
// with it the relay's conversion anchor -- forward without any extrinsic).
func (c *mockChain) advance(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advanceLocked(n)
}

// advanceLocked is advance's lock-free core: the #259 hook ops run with
// dispatch's mutex already held.
func (c *mockChain) advanceLocked(n int) {
	for range n {
		c.sealLocked()
	}
}

func (c *mockChain) seedEscrow(forkName string, leaseID uint64, lastSequence uint64, state byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forks[forkName].escrows[leaseID] = &mockEscrow{lastSequence: lastSequence, state: state}
}

func (c *mockChain) tipNumber() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return uint64(len(c.forks[c.active].blocks) - 1)
}

func (c *mockChain) pendingCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

func (c *mockChain) submissionCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.submissions
}

func (c *mockChain) escrowState(forkName string, leaseID uint64) (mockEscrow, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	escrow, ok := c.forks[forkName].escrows[leaseID]
	if !ok {
		return mockEscrow{}, false
	}
	return *escrow, true
}

// applyExtrinsic is the mini-pallet: pallet-escrow's acceptance rules for
// the two settlement calls, nothing more (no fees, no balance movement --
// the relay never reads those).
func (c *mockChain) applyExtrinsic(fork *mockFork, raw []byte) {
	callIdx, leaseID, sequence, ok := parseSettlementCall(raw)
	if !ok {
		return
	}
	escrow := fork.escrows[leaseID]
	if escrow == nil {
		return // EscrowNotFound
	}
	if escrow.state != escrowStateFunded {
		escrow.rejects++ // EscrowNotFunded
		return
	}
	if sequence <= escrow.lastSequence {
		escrow.rejects++ // EvidenceSequenceReplay
		return
	}
	escrow.lastSequence = sequence
	if callIdx == completeAndPayoutCallIndex {
		escrow.state = escrowStateCompleted
	}
	escrow.applies++
}

// parseSettlementCall decodes a relay-signed extrinsic down to its escrow
// call: (call index, lease_id, evidence sequence). The extrinsic layout
// is signCall's: Compact(len) ++ version(1) signerType(1) account(32)
// sigType(1) signature(64) ++ era(2, MORTAL since ADR-046/#230)
// Compact(nonce) Compact(tip) ++ call.
func parseSettlementCall(raw []byte) (callIdx byte, leaseID, sequence uint64, ok bool) {
	_, offset, err := decodeCompactUint(raw)
	if err != nil {
		return 0, 0, 0, false
	}
	body := raw[offset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64
	if len(body) < fixedPrefix+2 {
		return 0, 0, 0, false
	}
	pos := fixedPrefix + 2 // skip the 2-byte MORTAL era (ADR-046/#230)
	_, nonceLen, err := decodeCompactUint(body[pos:])
	if err != nil {
		return 0, 0, 0, false
	}
	pos += nonceLen
	_, tipLen, err := decodeCompactUint(body[pos:])
	if err != nil {
		return 0, 0, 0, false
	}
	pos += tipLen
	call := body[pos:]
	if len(call) < 2+8+16 || call[0] != escrowPalletIndex {
		return 0, 0, 0, false
	}
	args := call[2:]
	// args: call's lease_id u64 ++ summary (#234 layout: compact-prefixed
	// workload_id, then lease_id u64, sequence u64, ...).
	if len(args) < 8+2+8+8 {
		return 0, 0, 0, false
	}
	workloadLen, prefixLen, err := decodeCompactUint(args[8:])
	if err != nil || workloadLen == 0 || workloadLen > maxOnchainWorkloadIDLen {
		return 0, 0, 0, false
	}
	argsPos := 8 + prefixLen + int(workloadLen)
	if len(args) < argsPos+16 {
		return 0, 0, 0, false
	}
	if binary.LittleEndian.Uint64(args[argsPos:argsPos+8]) != binary.LittleEndian.Uint64(args[0:8]) {
		return 0, 0, 0, false // the encoder forbids this; belt and braces
	}
	return call[1], binary.LittleEndian.Uint64(args[0:8]), binary.LittleEndian.Uint64(args[argsPos+8 : argsPos+16]), true
}

func extrinsicSigner(raw []byte) ([32]byte, bool) {
	_, offset, err := decodeCompactUint(raw)
	if err != nil {
		return [32]byte{}, false
	}
	body := raw[offset:]
	if len(body) < 2+32 {
		return [32]byte{}, false
	}
	var account [32]byte
	copy(account[:], body[2:34])
	return account, true
}

// armHook stages a one-shot chain mutation to run inside the next dispatch
// of method, before its response is produced (#259): the hooked call
// answers from the post-mutation chain while every earlier read observed
// the pre-mutation chain. That is how the TOCTOU tests land a fork switch
// + finalization deterministically between two of the relay's reads --
// the mutation straddles the relay's read pair, with no barrier. The hook
// runs with the chain mutex held; it must only use the *Locked helpers.
func (c *mockChain) armHook(method string, hook func(*mockChain)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hookMethod = method
	c.hook = hook
}

// sealInclusionBlock seals one block on the active fork carrying a marker
// "extrinsic" and returns its number and hash: the inclusion
// waitForFinality's recorded hash is compared against. The block must
// carry SOMETHING: the mock's block hash covers the extrinsics, so an
// empty block would hash identically on both forks (same number, same
// parent, no extrinsics) and the reorg mismatch the #259 tests exist to
// produce would stay invisible. The marker is not a valid extrinsic --
// the mini-pallet's parseSettlementCall rejects it and moves no state,
// exactly as an unparseable extrinsic would be ignored.
func (c *mockChain) sealInclusionBlock() (uint64, [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = append(c.pending, []byte("inclusion-marker-#259"))
	number := c.sealLocked()
	return number, c.forks[c.active].blocks[number].hash
}

// The reorg steps the #259 tests interleave with the relay's finality
// reads. Each runs with the chain mutex held (dispatch calls hooks under
// c.mu), so they use the *Locked helpers.
func opSwitchToForkB(c *mockChain) { c.setActiveLocked("B") }

func opAdvanceActive(c *mockChain) { c.advanceLocked(102) }

func opFinalizeActiveTip(c *mockChain) {
	c.finalizeLocked(uint64(len(c.forks[c.active].blocks)) - 1)
}

// ---------------------------------------------------------------------------
// Mock RPC server
// ---------------------------------------------------------------------------

type rpcEnvelope struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func (c *mockChain) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeBadRequest(w, err)
			return
		}
		var envelope rpcEnvelope
		if err := json.Unmarshal(body, &envelope); err != nil {
			writeBadRequest(w, err)
			return
		}
		var params []json.RawMessage
		if len(envelope.Params) > 0 {
			if err := json.Unmarshal(envelope.Params, &params); err != nil {
				writeBadRequest(w, err)
				return
			}
		}
		result, rpcErr := c.dispatch(envelope.Method, params)
		w.Header().Set("Content-Type", "application/json")
		if rpcErr != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": envelope.ID,
				"error": map[string]any{"code": -32000, "message": rpcErr.Error()},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": envelope.ID, "result": result})
	})
}

func writeBadRequest(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusBadRequest)
}

func paramString(params []json.RawMessage, index int) (string, bool) {
	if index >= len(params) {
		return "", false
	}
	var value string
	if err := json.Unmarshal(params[index], &value); err != nil {
		return "", false
	}
	return value, true
}

func paramUint(params []json.RawMessage, index int) (uint64, bool) {
	if index >= len(params) {
		return 0, false
	}
	// chain_getBlockHash is called with a JSON number (the Go RPC client
	// marshals the uint64 directly); accept a hex string too, for
	// robustness against however the param is shaped.
	var number uint64
	if err := json.Unmarshal(params[index], &number); err == nil {
		return number, true
	}
	var value string
	if err := json.Unmarshal(params[index], &value); err == nil {
		decoded, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
		if err == nil && len(decoded) == 8 {
			return binary.LittleEndian.Uint64(decoded), true
		}
	}
	return 0, false
}

func (c *mockChain) dispatch(method string, params []json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// One-shot hook (#259): the staged mutation lands BEFORE this call's
	// response is produced, so this call answers from the post-mutation
	// chain while every earlier read observed the pre-mutation one. The
	// active-fork resolution below must therefore happen after the hook.
	if c.hookMethod == method && c.hook != nil {
		hook := c.hook
		c.hookMethod, c.hook = "", nil
		hook(c)
	}

	fork := c.forks[c.active]

	switch method {
	case "state_getRuntimeVersion":
		return map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}, nil

	case "chain_getFinalizedHead":
		height := c.finalized[c.active]
		if height >= uint64(len(fork.blocks)) {
			height = uint64(len(fork.blocks)) - 1
		}
		return "0x" + hex.EncodeToString(fork.blocks[height].hash[:]), nil

	case "chain_getHeader":
		block, err := c.headerParam(fork, params)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"parentHash":     "0x" + hex.EncodeToString(block.parentHash[:]),
			"number":         fmt.Sprintf("0x%x", block.number),
			"stateRoot":      "0x" + strings.Repeat("00", 32),
			"extrinsicsRoot": "0x" + strings.Repeat("00", 32),
		}, nil

	case "chain_getBlock":
		hash, ok := paramString(params, 0)
		if !ok {
			return nil, fmt.Errorf("chain_getBlock needs a hash")
		}
		block, err := c.blockByHash(fork, hash)
		if err != nil {
			return nil, err
		}
		extrinsics := make([]string, 0, len(block.extrinsics))
		for _, extrinsic := range block.extrinsics {
			extrinsics = append(extrinsics, "0x"+hex.EncodeToString(extrinsic))
		}
		return map[string]any{
			"block": map[string]any{
				"header": map[string]any{
					"parentHash":     "0x" + hex.EncodeToString(block.parentHash[:]),
					"number":         fmt.Sprintf("0x%x", block.number),
					"stateRoot":      "0x" + strings.Repeat("00", 32),
					"extrinsicsRoot": "0x" + strings.Repeat("00", 32),
				},
				"extrinsics": extrinsics,
			},
			"justifications": nil,
		}, nil

	case "chain_getBlockHash":
		number, ok := paramUint(params, 0)
		if !ok {
			return nil, fmt.Errorf("chain_getBlockHash needs a number")
		}
		if number >= uint64(len(fork.blocks)) {
			return nil, nil // null: beyond the head
		}
		return "0x" + hex.EncodeToString(fork.blocks[number].hash[:]), nil

	case "state_getStorage":
		keyHex, ok := paramString(params, 0)
		if !ok {
			return nil, fmt.Errorf("state_getStorage needs a key")
		}
		return c.storage(fork, keyHex, params)

	case "author_submitExtrinsic":
		extrinsicHex, ok := paramString(params, 0)
		if !ok {
			return nil, fmt.Errorf("author_submitExtrinsic needs encoded extrinsic")
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(extrinsicHex, "0x"))
		if err != nil {
			return nil, fmt.Errorf("decode submitted extrinsic: %w", err)
		}
		c.pending = append(c.pending, raw)
		c.submissions++
		digest := blake2b.Sum256(raw)
		return "0x" + hex.EncodeToString(digest[:]), nil

	default:
		return nil, fmt.Errorf("mock chain: unsupported RPC method %q", method)
	}
}

func (c *mockChain) headerParam(fork *mockFork, params []json.RawMessage) (mockBlock, error) {
	hash, ok := paramString(params, 0)
	if !ok {
		return fork.blocks[len(fork.blocks)-1], nil
	}
	return c.blockByHash(fork, hash)
}

func (c *mockChain) blockByHash(fork *mockFork, hash string) (mockBlock, error) {
	want, err := hex.DecodeString(strings.TrimPrefix(hash, "0x"))
	if err != nil || len(want) != 32 {
		return mockBlock{}, fmt.Errorf("malformed block hash %q", hash)
	}
	for _, block := range fork.blocks {
		if bytes.Equal(block.hash[:], want) {
			return block, nil
		}
	}
	return mockBlock{}, fmt.Errorf("unknown block hash %s", hash)
}

func (c *mockChain) storage(fork *mockFork, keyHex string, params []json.RawMessage) (any, error) {
	key, err := hex.DecodeString(strings.TrimPrefix(keyHex, "0x"))
	if err != nil {
		return nil, fmt.Errorf("malformed storage key: %w", err)
	}
	// Key layouts: twox128(pallet) ++ twox128(item) is 32 bytes; keyed
	// maps add blake2_128(key) (16) ++ the key itself. The blake2_128
	// component is not checked here -- TestEscrowStorageKey pins the
	// relay's key construction; the mock only needs to route the read.
	timestampPrefix := append(twox128([]byte("Timestamp")), twox128([]byte("Now"))...)
	escrowPrefix := append(twox128([]byte("Escrow")), twox128([]byte("Escrows"))...)
	accountPrefix := append(twox128([]byte("System")), twox128([]byte("Account"))...)

	switch {
	case len(key) == 32 && bytes.Equal(key, timestampPrefix):
		hash, _ := paramString(params, 1)
		block, err := c.blockByHash(fork, hash)
		if err != nil {
			return nil, nil // storage at an unknown block: absent
		}
		value := make([]byte, 8)
		binary.LittleEndian.PutUint64(value, uint64(block.timestamp.UnixMilli()))
		return "0x" + hex.EncodeToString(value), nil

	case len(key) == 32+16+8 && bytes.Equal(key[:32], escrowPrefix):
		leaseID := binary.LittleEndian.Uint64(key[len(key)-8:])
		escrow, ok := fork.escrows[leaseID]
		if !ok {
			return nil, nil
		}
		return "0x" + hex.EncodeToString(encodeMockEscrow(leaseID, escrow)), nil

	case len(key) == 32+16+32 && bytes.Equal(key[:32], accountPrefix):
		var account [32]byte
		copy(account[:], key[len(key)-32:])
		value := make([]byte, 68)
		binary.LittleEndian.PutUint32(value[0:4], c.nonces[account])
		return "0x" + hex.EncodeToString(value), nil

	default:
		return nil, nil
	}
}

// encodeMockEscrow builds the EscrowRecord SCALE bytes decodeEscrowRecord
// expects, from the mock's simplified state.
func encodeMockEscrow(leaseID uint64, escrow *mockEscrow) []byte {
	record := make([]byte, 0, 160)
	record = append(record, bytesRepeat(0xAA, 32)...)
	record = append(record, bytesRepeat(0xBB, 32)...)
	u64 := func(value uint64) {
		buf := make([]byte, 8)
		binary.LittleEndian.PutUint64(buf, value)
		record = append(record, buf...)
	}
	u32 := func(value uint32) {
		buf := make([]byte, 4)
		binary.LittleEndian.PutUint32(buf, value)
		record = append(record, buf...)
	}
	u64(leaseID)
	u64(1_000_000) // max_charge
	u64(1)         // price cpu
	u64(2)         // price ram
	u64(3)         // price storage
	u64(4)         // price network
	record = append(record, 0x01, 0x00)
	u64(escrow.lastSequence)
	record = append(record, escrow.state)
	u32(100) // funded_at
	if escrow.state == escrowStateFunded {
		record = append(record, 0x00) // settled_at None
	} else {
		record = append(record, 0x01)
		u32(200)
	}
	record = append(record, 0x00) // disputed_once
	u64(0)                        // cumulative_charged
	u64(0)                        // last_period_end (Unix seconds since #234)
	// ADR-047 Amendment 2 §2 (issue #231 slice 3): the block-number
	// counterpart -- written wherever a period was accepted (the mock's
	// signal: evidence submitted or a terminal state), None otherwise.
	if escrow.lastSequence > 0 || escrow.state != escrowStateFunded {
		record = append(record, 0x01) // last_period_end_block Some
		u32(250)
	} else {
		record = append(record, 0x00) // last_period_end_block None
	}
	if escrow.lastSequence == 0 {
		record = append(record, 0x00) // last_streamed_at None
	} else {
		record = append(record, 0x01)
		u32(300)
	}
	return record
}

func bytesRepeat(value byte, count int) []byte {
	out := make([]byte, count)
	for index := range out {
		out[index] = value
	}
	return out
}

// ---------------------------------------------------------------------------
// Relay fixture
// ---------------------------------------------------------------------------

type relayFixture struct {
	t        *testing.T
	ctx      context.Context
	chain    *mockChain
	relay    *SettlementRelay
	db       *settlementFixture
	anchor   finalizedAnchor
	deadline time.Time
}

func testRelayConfig() SettlementRelayConfig {
	return SettlementRelayConfig{
		PollInterval: 20 * time.Millisecond,
		RowDeadline:  5 * time.Second,
		StaleAfter:   30 * time.Second,
		// A near-zero (but not unset -- 0 means "take the 1-minute
		// default") backoff floor, so requeued rows are immediately
		// re-claimable across the test's batches. The floor's own
		// behavior is unit-tested in escrow_postgres_test.go.
		Backoff:     time.Millisecond,
		MaxAttempts: 3,
		MaxInFlight: 4,
	}
}

// newRelayFixture builds a fixture whose chain has 100 sealed + finalized
// blocks on fork A, so the relay's conversion anchor is a real (non-
// genesis) finalized header. Settlement periods seeded through this
// fixture convert to deterministic block numbers relative to that anchor.
func newRelayFixture(t *testing.T, config SettlementRelayConfig) *relayFixture {
	t.Helper()
	ctx, db := newSettlementFixture(t)
	chain := newMockChain(t)
	chain.advance(100)
	chain.finalize(100)

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate relay signing key: %v", err)
	}
	rpc, err := NewRPCClient(chain.url(), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		t.Fatalf("configure RPC: %v", err)
	}
	registrar := &Registrar{rpc: rpc, privateKey: privateKey, pollInterval: 10 * time.Millisecond}
	copy(registrar.account[:], privateKey.Public().(ed25519.PublicKey))

	relay, err := NewSettlementRelay(db.pool, registrar, config)
	if err != nil {
		t.Fatalf("configure relay: %v", err)
	}
	anchor := finalizedAnchor{
		blockNumber: 100,
		timestamp:   chain.genesisTime.Add(100 * time.Duration(auraSlotSeconds) * time.Second),
	}
	return &relayFixture{t: t, ctx: ctx, chain: chain, relay: relay, db: db, anchor: anchor, deadline: time.Now().Add(45 * time.Second)}
}

// seedSettlement inserts a settlement row whose period converts against
// the fixture's anchor to [anchor-20 blocks, anchor].
func (rf *relayFixture) seedSettlement(sequence int64, kind string) string {
	rf.t.Helper()
	periodEnd := rf.anchor.timestamp
	periodStart := periodEnd.Add(-60 * time.Second) // 20 slots at 3 s
	settlementID := uuid.NewString()
	if _, err := rf.db.pool.Exec(rf.ctx, `
		INSERT INTO escrow_settlements (
			settlement_id, lease_id, sequence, evidence_id, kind, period_start, period_end,
			charge_total, status, attempts, updated_at
		) VALUES ($1, 42, $2, $3, $4, $5, $6, 100, 'queued', 0, now())`,
		settlementID, sequence, rf.db.evidenceID, kind, periodStart, periodEnd); err != nil {
		rf.t.Fatalf("seed settlement: %v", err)
	}
	return settlementID
}

// runBatchAsync starts one synchronous batch in the background; the
// returned func blocks until the batch completes (or the test fails).
func (rf *relayFixture) runBatchAsync() func() {
	rf.t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rf.relay.runBatch(rf.ctx)
	}()
	return func() {
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			rf.t.Fatal("relay batch did not complete in time")
		}
	}
}

func (rf *relayFixture) waitUntil(condition func() bool, description string) {
	rf.t.Helper()
	if !rf.waitUntilBool(condition, rf.deadline.Sub(time.Now())) {
		rf.t.Fatalf("timed out waiting for: %s", description)
	}
}

// waitUntilBool is waitUntil's non-fatal sibling: it reports whether the
// condition held within the window, for loops that must recover from a
// transient miss (e.g. a submission RPC that flaked under load).
func (rf *relayFixture) waitUntilBool(condition func() bool, window time.Duration) bool {
	rf.t.Helper()
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if condition() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return condition()
}

func (rf *relayFixture) settlementStatus(settlementID string) (string, *string, int) {
	rf.t.Helper()
	var status string
	var lastError *string
	var attempts int
	err := rf.db.pool.QueryRow(rf.ctx,
		`SELECT status, last_error, attempts FROM escrow_settlements WHERE settlement_id = $1`, settlementID).
		Scan(&status, &lastError, &attempts)
	if err != nil {
		rf.t.Fatalf("read settlement %s: %v", settlementID, err)
	}
	return status, lastError, attempts
}

// pointerText renders a nullable column's value for a failure message.
// %v on the pointer prints its address (the 0xc00041a580 in #247's CI
// log) instead of the value the column holds, which turns the diagnostic
// into an unreadable heap pointer; dereferencing makes the next failure
// say WHAT happened.
func pointerText[T any](p *T) string {
	if p == nil {
		return "<NULL>"
	}
	return fmt.Sprint(*p)
}

// inclusionRecorded reports whether the relay has located its inclusion
// block for the row (block_number persisted) -- the deterministic point
// after which a fork switch produces a reorg-requeue rather than a
// never-found inclusion.
func (rf *relayFixture) inclusionRecorded(settlementID string) bool {
	rf.t.Helper()
	var recorded bool
	err := rf.db.pool.QueryRow(rf.ctx,
		`SELECT block_number IS NOT NULL FROM escrow_settlements WHERE settlement_id = $1`, settlementID).
		Scan(&recorded)
	if err != nil {
		rf.t.Fatalf("read settlement %s: %v", settlementID, err)
	}
	return recorded
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TestRelayHappyPathStreamSettleFinalizes is the design §4 Slice-1
// happy path: claim -> convert -> pre-checks -> direct-signed submission
// -> inclusion -> GRANDPA finality -> storage-confirmed finalization,
// with the on-chain escrow accepting exactly the one evidence.
func TestRelayHappyPathStreamSettleFinalizes(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)

	wait := rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "the relay to submit the settlement extrinsic")
	rf.chain.seal()
	rf.chain.finalize(rf.chain.tipNumber())
	wait()

	status, lastError, attempts := rf.settlementStatus(settlementID)
	if status != settlementStatusFinalized {
		t.Fatalf("row status = %s (last_error=%s), want finalized", status, pointerText(lastError))
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
	escrow, ok := rf.chain.escrowState("A", 42)
	if !ok || escrow.lastSequence != 1 || escrow.applies != 1 {
		t.Fatalf("escrow state = %+v, want lastSequence=1 applies=1", escrow)
	}
	if rf.chain.submissionCount() != 1 {
		t.Fatalf("submissions = %d, want 1", rf.chain.submissionCount())
	}

	// The row must carry the conversion, the tx hash, and the finalized
	// inclusion block's number+hash (design §3.2's audit columns).
	var onchainStart, onchainEnd, blockNumber *int64
	var txHash, blockHash []byte
	err := rf.db.pool.QueryRow(rf.ctx,
		`SELECT onchain_start, onchain_end, tx_hash, block_number, block_hash FROM escrow_settlements WHERE settlement_id = $1`,
		settlementID).Scan(&onchainStart, &onchainEnd, &txHash, &blockNumber, &blockHash)
	if err != nil {
		t.Fatalf("read settlement columns: %v", err)
	}
	if onchainStart == nil || *onchainStart != 80 || onchainEnd == nil || *onchainEnd != 100 {
		t.Fatalf("conversion = %s/%s, want 80/100", pointerText(onchainStart), pointerText(onchainEnd))
	}
	if blockNumber == nil || *blockNumber != 101 {
		t.Fatalf("block_number = %s, want 101 (the sealed block)", pointerText(blockNumber))
	}
	if len(txHash) != 32 || len(blockHash) != 32 {
		t.Fatalf("tx_hash/block_hash lengths = %d/%d, want 32/32", len(txHash), len(blockHash))
	}
}

// A period put back in the queue for a retry is still paid when the lease's next
// one arrives: the next one waits for it, and the chain takes both, in order.
func TestRelayPaysARetriedPeriodBeforeTheNextOne(t *testing.T) {
	config := testRelayConfig()
	config.Backoff = time.Minute
	rf := newRelayFixture(t, config)
	first := rf.seedSettlement(1, settlementKindStream)
	second := rf.seedSettlement(2, settlementKindStream)
	evidence := uuid.NewString()
	for _, statement := range []string{
		`CREATE TEMP TABLE next_evidence ON COMMIT DROP AS SELECT * FROM metering_evidence;
		 UPDATE next_evidence SET sequence = 2, evidence_id = '` + evidence + `';
		 INSERT INTO metering_evidence SELECT * FROM next_evidence`,
		`UPDATE escrow_settlements SET evidence_id = '` + evidence + `' WHERE settlement_id = '` + second + `'`,
	} {
		if _, err := rf.db.pool.Exec(rf.ctx, statement); err != nil {
			t.Fatalf("give the second period its own evidence: %v", err)
		}
	}
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)
	age := func(age string) {
		if _, err := rf.db.pool.Exec(rf.ctx,
			`UPDATE escrow_settlements SET attempts = 1, updated_at = now() - $2::interval WHERE settlement_id = $1`, first, age); err != nil {
			t.Fatal(err)
		}
	}

	age("0 seconds")
	rf.runBatchAsync()()
	if rf.chain.submissionCount() != 0 {
		t.Fatal("the later period was submitted while the earlier one waits for its retry")
	}

	age("2 minutes")
	for i, settlementID := range []string{first, second} {
		wait := rf.runBatchAsync()
		rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "the next period to be submitted")
		rf.chain.seal()
		rf.chain.finalize(rf.chain.tipNumber())
		wait()
		if status, lastError, _ := rf.settlementStatus(settlementID); status != settlementStatusFinalized {
			t.Fatalf("sequence %d: status = %s (last_error=%s), want finalized", i+1, status, pointerText(lastError))
		}
	}
	escrow, _ := rf.chain.escrowState("A", 42)
	if escrow.lastSequence != 2 || escrow.applies != 2 {
		t.Fatalf("escrow = %+v, want both periods applied", escrow)
	}
}

// TestRelayReplayedEvidenceIsSupersededWithoutSubmitting is the design
// §4 Slice-1 replay case: the evidence is already accepted on-chain
// (another relayer, or our own surviving pre-reorg inclusion), so the
// relay classifies the row superseded -- a success for the accrual --
// and never wastes a transaction.
func TestRelayReplayedEvidenceIsSupersededWithoutSubmitting(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 5, escrowStateFunded) // sequence 5 already accepted

	wait := rf.runBatchAsync()
	wait()

	status, lastError, attempts := rf.settlementStatus(settlementID)
	if status != settlementStatusSuperseded {
		t.Fatalf("row status = %s (last_error=%s), want superseded", status, pointerText(lastError))
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (the claim happened before the pre-check)", attempts)
	}
	if rf.chain.submissionCount() != 0 {
		t.Fatalf("submissions = %d, want 0 (a doomed transaction must not be wasted)", rf.chain.submissionCount())
	}
}

// TestRelayReorgRequeuesAndResubmitsExactlyOnce is design §3.9's
// two-fork model: fork A includes the settlement but never finalizes it;
// fork B wins without it; the relay detects the recorded inclusion is no
// longer canonical, requeues, resubmits, and the evidence is applied
// exactly once on the winning chain.
func TestRelayReorgRequeuesAndResubmitsExactlyOnce(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)
	rf.chain.seedEscrow("B", 42, 0, escrowStateFunded)

	// First attempt: include on fork A, never finalize.
	wait := rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "first submission")
	rf.chain.seal() // included on A, applied to A's escrow state
	rf.waitUntil(func() bool {
		return rf.inclusionRecorded(settlementID)
	}, "the relay to record the inclusion (still submitting, not finalized)")

	// Fork B wins: switch the active fork and advance + finalize it past
	// the recorded inclusion height, so the relay sees a canonical-hash
	// MISMATCH at that height (the true reorg signal), not a missing
	// block. B never saw the extrinsic.
	rf.chain.switchFork("B")
	rf.chain.advance(102)
	rf.chain.finalize(rf.chain.tipNumber())

	// The relay's finality poll must now see the recorded block is no
	// longer canonical at its height and requeue the row.
	rf.waitUntil(func() bool {
		status, _, _ := rf.settlementStatus(settlementID)
		return status == settlementStatusQueued
	}, "the reorg to requeue the row")
	wait()
	// Let the requeue's updated_at clear the 1 ms backoff floor before
	// the next batch claims the row again.
	time.Sleep(20 * time.Millisecond)

	status, lastError, attempts := rf.settlementStatus(settlementID)
	if status != settlementStatusQueued || attempts != 1 {
		t.Fatalf("after reorg: status=%s attempts=%d (last_error=%s), want queued/1", status, attempts, pointerText(lastError))
	}

	// Second attempt on the winning fork: the relay resubmits, B includes
	// and finalizes it, and the evidence lands exactly once.
	wait = rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.submissionCount() >= 2 }, "the resubmission")
	rf.chain.seal()
	rf.chain.finalize(rf.chain.tipNumber())
	wait()

	status, lastError, attempts = rf.settlementStatus(settlementID)
	if status != settlementStatusFinalized {
		t.Fatalf("final status = %s, want finalized", status)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2 (one per submission)", attempts)
	}
	if lastError == nil || !strings.Contains(*lastError, "an earlier attempt submitted 0x") {
		t.Fatalf("note = %s, want the first attempt's hash kept", pointerText(lastError))
	}
	winning, _ := rf.chain.escrowState("B", 42)
	if winning.lastSequence != 1 || winning.applies != 1 {
		t.Fatalf("winning-fork escrow = %+v, want lastSequence=1 applies=1 (exactly once)", winning)
	}
	losing, _ := rf.chain.escrowState("A", 42)
	if losing.applies != 1 {
		t.Fatalf("losing-fork escrow = %+v, want the reverted inclusion to have applied exactly once there", losing)
	}
}

// TestRelaySurvivingInclusionIsSupersededOnResubmission covers the other
// half of design §3.9: the reorged-out inclusion SURVIVED on the winning
// fork (already finalized there when the relay comes back), so the
// resubmission would be rejected EvidenceSequenceReplay -- the relay's
// pre-check sees the accepted sequence and classifies superseded without
// submitting. The money moved exactly once either way.
//
// The chain mutations are staged behind a causal barrier (#247). The
// relay's finality gate proves finality with two separate reads -- the
// canonical hash at the recorded height, then the finalized head's
// number -- and applying the fork switch and B's finalization together
// used to let a single poll straddle them: the canonical-hash read
// answered from the old fork, the finalized-head read from the new one,
// and the relay "confirmed" the reorged-out inclusion as finalized
// instead of requeueing for the superseding resubmission this test
// covers.
func TestRelaySurvivingInclusionIsSupersededOnResubmission(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)
	rf.chain.seedEscrow("B", 42, 0, escrowStateFunded)

	wait := rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "first submission")
	rf.chain.seal()
	rf.waitUntil(func() bool {
		return rf.inclusionRecorded(settlementID)
	}, "inclusion recorded")

	// The reorg: B becomes canonical past the recorded inclusion height.
	// B is deliberately not finalized and does not yet show the surviving
	// sequence -- a poll straddling this mutation can only see the old
	// fork's canonical hash against B's zero finalized head, which never
	// confirms; the next poll sees the mismatch (or the height vanishing
	// mid-switch) and requeues.
	rf.chain.switchFork("B")
	rf.chain.advance(102)

	// Causal barrier: the row is 'submitting' with its inclusion recorded,
	// so only the relay's own reorg handling can move it back to queued.
	// Observing the requeue proves no finality poll of this row is still
	// in flight, so the two state changes that could produce a false
	// confirmation cannot land mid-poll.
	rf.waitUntil(func() bool {
		status, _, _ := rf.settlementStatus(settlementID)
		return status == settlementStatusQueued
	}, "the reorg to requeue the row")

	// The surviving inclusion, materialized only now that the relay has
	// stopped polling this row: B's escrow holds the sequence (the
	// reorged-out inclusion survived there) and B is finalized past the
	// recorded inclusion height.
	rf.chain.seedEscrow("B", 42, 1, escrowStateFunded)
	rf.chain.finalize(rf.chain.tipNumber())

	// Let the first batch finish (it requeued on the reorg), then run a
	// second batch: the pre-check must supersede without submitting.
	wait()
	time.Sleep(20 * time.Millisecond)
	wait = rf.runBatchAsync()
	wait()

	status, lastError, _ := rf.settlementStatus(settlementID)
	if status != settlementStatusSuperseded {
		t.Fatalf("status = %s (last_error=%s), want superseded", status, pointerText(lastError))
	}
	if lastError == nil || !strings.Contains(*lastError, "already accepted sequence 1") {
		t.Fatalf("last_error = %s, want the pre-check's surviving-sequence note", pointerText(lastError))
	}
	if rf.chain.submissionCount() != 1 {
		t.Fatalf("submissions = %d, want 1 (the resubmission must not happen)", rf.chain.submissionCount())
	}
	winning, _ := rf.chain.escrowState("B", 42)
	if winning.lastSequence != 1 {
		t.Fatalf("winning escrow = %+v, want the surviving sequence 1", winning)
	}
}

// TestRelayDisputedEscrowHoldsRowQueuedWithoutSpendingAttempts is design
// §3.6's dispute hold: the row stays queued (operator-visible), the claim
// does not burn its attempt budget, and no doomed transaction is
// submitted while resolve_dispute (EnsureRoot, never automated) is pending.
func TestRelayDisputedEscrowHoldsRowQueuedWithoutSpendingAttempts(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateDisputed)

	wait := rf.runBatchAsync()
	wait()

	status, lastError, attempts := rf.settlementStatus(settlementID)
	if status != settlementStatusQueued {
		t.Fatalf("status = %s, want queued (held)", status)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (the hold undoes this claim's increment and keeps the count; never zero)", attempts)
	}
	if lastError == nil || !strings.Contains(*lastError, "Disputed") {
		t.Fatalf("last_error = %s, want a Disputed note", pointerText(lastError))
	}
	if rf.chain.submissionCount() != 0 {
		t.Fatalf("submissions = %d, want 0", rf.chain.submissionCount())
	}
}

// TestRelayTerminalSettlementOnCompletedEscrowIsIdempotentSuccess is J8:
// a terminal settlement against an escrow that is already terminal means
// "nothing left to settle" -- a success, classified superseded here
// (terminal, no transaction needed), never a retry-forever error.
func TestRelayTerminalSettlementOnCompletedEscrowIsIdempotentSuccess(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindTerminal)
	rf.chain.seedEscrow("A", 42, 3, escrowStateCompleted)

	wait := rf.runBatchAsync()
	wait()

	status, lastError, _ := rf.settlementStatus(settlementID)
	if status != settlementStatusSuperseded {
		t.Fatalf("status = %s (last_error=%s), want superseded (idempotent terminal success)", status, pointerText(lastError))
	}
	if rf.chain.submissionCount() != 0 {
		t.Fatalf("submissions = %d, want 0", rf.chain.submissionCount())
	}
}

// TestRelayDeadlineRequeuesWithoutKillingTheRow: a chain that never
// includes must not fail the row -- the deadline returns it to queued
// with its attempt spent, ready for the next batch.
func TestRelayDeadlineRequeuesWithoutKillingTheRow(t *testing.T) {
	config := testRelayConfig()
	config.RowDeadline = 300 * time.Millisecond
	rf := newRelayFixture(t, config)
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)

	wait := rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "submission before the deadline")
	wait() // the batch must complete via the deadline requeue, not hang

	status, lastError, attempts := rf.settlementStatus(settlementID)
	if status != settlementStatusQueued {
		t.Fatalf("status = %s, want queued", status)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
	if lastError == nil || !strings.Contains(*lastError, "deadline") {
		t.Fatalf("last_error = %s, want a deadline note", pointerText(lastError))
	}
}

// TestRelayBoundedAttemptsReachFailedTerminal: a chain that includes the
// extrinsic but never accepts it (dispatch always fails, escrow unmoved)
// must reach failed_terminal after MaxAttempts -- operator-visible, never
// retried forever, never silently dropped.
func TestRelayBoundedAttemptsReachFailedTerminal(t *testing.T) {
	config := testRelayConfig()
	config.MaxAttempts = 2
	rf := newRelayFixture(t, config)
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)
	rf.chain.failDispatch = true

	// Loop until the row reaches failed_terminal (or the fixture deadline
	// blows the test up). Each iteration runs one batch, seals whatever it
	// submitted, and finalizes it; if a batch ended without submitting (an
	// RPC flake under load requeues the row), the loop simply runs another
	// batch -- the attempt budget only grows on real submissions.
	deadline := time.Now().Add(45 * time.Second)
	for {
		status, _, _ := rf.settlementStatus(settlementID)
		if status == settlementStatusFailedTerminal {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("row never reached failed_terminal (status=%s, submissions=%d)", status, rf.chain.submissionCount())
		}
		wait := rf.runBatchAsync()
		if !rf.waitUntilBool(func() bool { return rf.chain.pendingCount() > 0 }, 5*time.Second) {
			// The batch ended (or is ending) without a submission -- an
			// RPC flake under load requeues the row; retry with another
			// batch rather than burning the attempt budget.
			wait()
			time.Sleep(20 * time.Millisecond)
			continue
		}
		rf.chain.seal()
		rf.chain.finalize(rf.chain.tipNumber())
		wait()
		time.Sleep(20 * time.Millisecond)
	}

	_, lastError, attempts := rf.settlementStatus(settlementID)
	if attempts != config.MaxAttempts {
		t.Fatalf("attempts = %d, want %d", attempts, config.MaxAttempts)
	}
	if rf.chain.submissionCount() != config.MaxAttempts {
		t.Fatalf("submissions = %d, want %d (bounded, not infinite)", rf.chain.submissionCount(), config.MaxAttempts)
	}
	if lastError == nil || !strings.Contains(*lastError, "not confirmed") {
		t.Fatalf("last_error = %s, want a not-confirmed note", pointerText(lastError))
	}
}

// TestRelayStaleClaimIsSweptAndReprocessed covers the crashed-worker
// recovery path: a row left submitting by a dead worker (updated_at too
// old) is swept back to queued by the next batch's stale sweep and then
// settled normally.
func TestRelayStaleClaimIsSweptAndReprocessed(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	// Simulate a crashed worker: the row is stuck in submitting with a
	// stale timestamp.
	if _, err := rf.db.pool.Exec(rf.ctx, `
		UPDATE escrow_settlements SET status = 'submitting', attempts = 1, updated_at = now() - interval '1 hour'
		WHERE settlement_id = $1`, settlementID); err != nil {
		t.Fatalf("stale the row: %v", err)
	}
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)

	config := rf.relay.cfg
	config.StaleAfter = time.Minute
	sweptRelay, err := NewSettlementRelay(rf.db.pool, rf.relay.registrar, config)
	if err != nil {
		t.Fatalf("configure swept relay: %v", err)
	}
	rf.relay = sweptRelay

	wait := rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "the swept row to be resubmitted")
	rf.chain.seal()
	rf.chain.finalize(rf.chain.tipNumber())
	wait()

	status, _, _ := rf.settlementStatus(settlementID)
	if status != settlementStatusFinalized {
		t.Fatalf("status = %s, want finalized after the stale sweep", status)
	}
}

// ---------------------------------------------------------------------------
// #259: the waitForFinality two-read TOCTOU
// ---------------------------------------------------------------------------

// TestWaitForFinalityNeverConfirmsReorgedInclusion is the #259 regression
// at the unit level. waitForFinality proves finality with two reads -- the
// finalized head's number, then the canonical hash at the recorded height
// -- and pre-#259 read them in the opposite order, so a fork switch plus
// finalization landing between the reads could pair the old fork's
// matching canonical hash with the new fork's finalized number and confirm
// a reorged-out inclusion. The mock chain's one-shot hook (armHook) lands
// the reorg atomically at a read boundary -- the hooked call answers from
// the post-mutation chain, every earlier read saw the pre-mutation one --
// and the table walks the landings and the reorg-step orders the race
// could take. At NO interleaving may waitForFinality return nil (report
// finalized) for an inclusion the active chain no longer carries at the
// recorded height.
func TestWaitForFinalityNeverConfirmsReorgedInclusion(t *testing.T) {
	type toctouCase struct {
		name          string
		hookMethod    string
		ops           []func(*mockChain)
		finalizeFirst bool // finalize the inclusion on fork A before the call (control)
		wantFinalized bool
		wantReorged   bool
	}
	switchAdvanceFinalize := []func(*mockChain){opSwitchToForkB, opAdvanceActive, opFinalizeActiveTip}

	tests := []toctouCase{
		{
			name:          "control: no reorg, inclusion finalized on fork A confirms",
			finalizeFirst: true,
			wantFinalized: true,
		},
		{
			// The pre-#259 fatal landing: the canonical hash read (the
			// FIRST read in the old order) answers from fork A, the
			// finalized head (the second read) from the reorged-to fork
			// B -- a matching hash paired with a finalized number above
			// it. The fixed order reads the finalized head first, so the
			// landing instead pairs B's finalized number with B's hash
			// at the height: a mismatch, never a confirmation.
			name:        "switch+advance+finalize lands before the finalized-head read",
			hookMethod:  "chain_getFinalizedHead",
			ops:         switchAdvanceFinalize,
			wantReorged: true,
		},
		{
			// The fixed order's own window: the finalized head answers
			// from fork A (below the inclusion height), the canonical
			// hash read lands after the reorg and answers from fork B.
			name:        "switch+advance+finalize lands between the two reads",
			hookMethod:  "chain_getBlockHash",
			ops:         switchAdvanceFinalize,
			wantReorged: true,
		},
		{
			// A visible reorg the finalized head has not caught up with:
			// the canonical-hash read in the not-yet-final branch is the
			// reorg detector -- prompt requeue, still never a confirmation.
			name:        "reorg visible but not finalized: prompt requeue via the hash read",
			hookMethod:  "chain_getFinalizedHead",
			ops:         []func(*mockChain){opSwitchToForkB, opAdvanceActive},
			wantReorged: true,
		},
		{
			name:       "bare fork switch: the inclusion height vanishes, never a confirmation",
			hookMethod: "chain_getFinalizedHead",
			ops:        []func(*mockChain){opSwitchToForkB},
		},
	}

	// Every order the three reorg steps can take, applied atomically at
	// the finalized-head read. Orders that advance or finalize fork A
	// before the switch move the OLD fork (the two that finalize A past
	// the inclusion model a state a real chain cannot reach -- finality
	// is irreversible -- but the relay must still not confirm: it trusts
	// only the finalized head the node reports NOW, and fork B's never
	// carried the inclusion). None of the orders may confirm.
	for _, perm := range []struct {
		name string
		ops  []func(*mockChain)
	}{
		{"switch, advance, finalize", []func(*mockChain){opSwitchToForkB, opAdvanceActive, opFinalizeActiveTip}},
		{"switch, finalize, advance", []func(*mockChain){opSwitchToForkB, opFinalizeActiveTip, opAdvanceActive}},
		{"advance, switch, finalize", []func(*mockChain){opAdvanceActive, opSwitchToForkB, opFinalizeActiveTip}},
		{"advance, finalize, switch", []func(*mockChain){opAdvanceActive, opFinalizeActiveTip, opSwitchToForkB}},
		{"finalize, switch, advance", []func(*mockChain){opFinalizeActiveTip, opSwitchToForkB, opAdvanceActive}},
		{"finalize, advance, switch", []func(*mockChain){opFinalizeActiveTip, opAdvanceActive, opSwitchToForkB}},
	} {
		tests = append(tests, toctouCase{
			name:       "reorg-step order -- " + perm.name + ": never confirms",
			hookMethod: "chain_getFinalizedHead",
			ops:        perm.ops,
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rf := newRelayFixture(t, testRelayConfig())
			number, hash := rf.chain.sealInclusionBlock()
			if tt.finalizeFirst {
				rf.chain.finalize(number)
			}
			if tt.hookMethod != "" {
				ops := tt.ops
				rf.chain.armHook(tt.hookMethod, func(c *mockChain) {
					for _, op := range ops {
						op(c)
					}
				})
			}
			// A probe row that does not exist: the resolving cases must
			// never reach the polling path's heartbeat, so an unexpected
			// poll surfaces as errRowNoLongerClaimed instead of hanging.
			probe := EscrowSettlement{SettlementID: uuid.NewString(), LeaseID: 42, Sequence: 1, Kind: settlementKindStream}
			ctx, cancel := context.WithTimeout(rf.ctx, 5*time.Second)
			defer cancel()
			err := rf.relay.waitForFinality(ctx, probe, number, hash)

			if tt.wantFinalized {
				if err != nil {
					t.Fatalf("waitForFinality() = %v, want nil (finalized)", err)
				}
				return
			}
			if err == nil {
				t.Fatal("waitForFinality() = nil (finalized) for a reorged-out inclusion -- the two-read TOCTOU (#259)")
			}
			if tt.wantReorged && !errors.Is(err, errInclusionReorged) {
				t.Fatalf("waitForFinality() = %v, want %v", err, errInclusionReorged)
			}
		})
	}
}

// TestWaitForFinalityKeepsPollingWhileHeadBelowInclusion pins the other
// side of the #259 argument: a canonical-hash match at the inclusion
// height is NOT finality on its own. With the finalized head below the
// inclusion height, waitForFinality must keep polling (heartbeating the
// claim) instead of confirming -- the hash match must not become a
// confirmation path just because it is now read second.
func TestWaitForFinalityKeepsPollingWhileHeadBelowInclusion(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	number, hash := rf.chain.sealInclusionBlock()
	settlementID := rf.db.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusSubmitting, 1, 0)

	ctx, cancel := context.WithTimeout(rf.ctx, 150*time.Millisecond)
	defer cancel()
	err := rf.relay.waitForFinality(ctx,
		EscrowSettlement{SettlementID: settlementID, LeaseID: 42, Sequence: 1, Kind: settlementKindStream},
		number, hash)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitForFinality() = %v, want context.DeadlineExceeded (the finalized head never reaches the inclusion height: keep polling, never confirm on the hash match alone)", err)
	}
}

// TestRelayReorgBetweenFinalityReadsRequeuesNotConfirms is the #259
// end-to-end regression: the fork switch and finalization land INSIDE the
// relay's finality poll -- the one-shot hook fires on the finalized-head
// read, so the poll straddles the mutation exactly the way the pre-#259
// race did, with no barrier. (The barrier #256 added to
// TestRelaySurvivingInclusionIsSupersededOnResubmission exists to keep
// that race from making the test itself flaky; here the race is the
// subject.) Pre-fix, the poll paired the old fork's matching canonical
// hash with the new fork's finalized number and "confirmed" the reorged-
// out inclusion; the row must instead take the reorg requeue, and the
// next batch must settle it legitimately on the winning fork.
func TestRelayReorgBetweenFinalityReadsRequeuesNotConfirms(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)
	rf.chain.seedEscrow("B", 42, 0, escrowStateFunded)

	wait := rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "first submission")
	rf.chain.seal() // the inclusion lands on fork A
	rf.waitUntil(func() bool { return rf.inclusionRecorded(settlementID) }, "inclusion recorded")

	// Land the reorg inside the finality poll: the hook runs with the
	// chain mutex held, before the finalized-head response is produced,
	// so this poll's reads straddle the fork switch + finalization.
	rf.chain.armHook("chain_getFinalizedHead", func(c *mockChain) {
		opSwitchToForkB(c)
		opAdvanceActive(c)
		opFinalizeActiveTip(c)
	})

	wait() // the batch must complete via the reorg requeue, not a confirmation

	status, lastError, attempts := rf.settlementStatus(settlementID)
	if status == settlementStatusFinalized {
		t.Fatalf("row finalized on the reorged-out inclusion (last_error=%s): the two-read TOCTOU confirmed a reorg (#259)", pointerText(lastError))
	}
	if status != settlementStatusQueued || attempts != 1 {
		t.Fatalf("after reorg: status=%s attempts=%d (last_error=%s), want queued/1", status, attempts, pointerText(lastError))
	}
	if lastError == nil || !strings.Contains(*lastError, "reorged out") {
		t.Fatalf("last_error = %s, want the reorg requeue note (pre-fix the poll confirmed instead and requeued as 'not confirmed')", pointerText(lastError))
	}

	// Let the requeue's updated_at clear the 1 ms backoff floor before
	// the next batch claims the row (as in TestRelayReorgRequeuesAndResubmitsExactlyOnce).
	time.Sleep(20 * time.Millisecond)
	wait = rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.submissionCount() >= 2 }, "the resubmission")
	rf.chain.seal() // B includes and applies the resubmission
	rf.chain.finalize(rf.chain.tipNumber())
	wait()

	status, lastError, attempts = rf.settlementStatus(settlementID)
	if status != settlementStatusFinalized {
		t.Fatalf("final status = %s (last_error=%s), want finalized on the winning fork", status, pointerText(lastError))
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2 (one per submission)", attempts)
	}
	winning, _ := rf.chain.escrowState("B", 42)
	if winning.lastSequence != 1 || winning.applies != 1 {
		t.Fatalf("winning escrow = %+v, want lastSequence=1 applies=1 (exactly once)", winning)
	}
}

// A settlement row must not reach the chain while another caller holds the
// Registrar's nonce mutex: the nonce is read from finalized state, so an
// interleaved submission would reuse it.
func TestRelaySubmitsOnlyWhileHoldingTheRegistrarNonceMutex(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)

	if err := rf.relay.registrar.lock(rf.ctx); err != nil {
		t.Fatalf("take the nonce mutex: %v", err)
	}
	wait := rf.runBatchAsync()
	if rf.waitUntilBool(func() bool { return rf.chain.pendingCount() > 0 }, 500*time.Millisecond) {
		rf.relay.registrar.mu.Unlock()
		wait()
		t.Fatal("a settlement went out while another caller held the Registrar's nonce mutex")
	}
	rf.relay.registrar.mu.Unlock()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "the relay to submit once the mutex is free")
	rf.chain.seal()
	rf.chain.finalize(rf.chain.tipNumber())
	wait()

	if status, _, _ := rf.settlementStatus(settlementID); status != settlementStatusFinalized {
		t.Fatalf("status = %s, want finalized once the mutex was released", status)
	}
}

// The row releases the nonce mutex when it ends, so Registrar calls proceed.
func TestRelayReleasesTheNonceMutexWhenTheRowEnds(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)

	wait := rf.runBatchAsync()
	wait()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := rf.relay.registrar.lock(ctx); err != nil {
		t.Fatalf("the nonce mutex stayed held after the row ended: %v", err)
	}
	rf.relay.registrar.mu.Unlock()
}

// The extrinsic hash is on the row as soon as the pool accepts it, so a crash
// before inclusion leaves the next attempt something to look for.
func TestRelayRecordsTheSubmittedHashBeforeInclusion(t *testing.T) {
	rf := newRelayFixture(t, testRelayConfig())
	settlementID := rf.seedSettlement(1, settlementKindStream)
	rf.chain.seedEscrow("A", 42, 0, escrowStateFunded)

	wait := rf.runBatchAsync()
	rf.waitUntil(func() bool { return rf.chain.pendingCount() > 0 }, "the relay to submit the settlement extrinsic")
	// The pool sees the extrinsic before the relay writes its hash on the row,
	// so wait for the row, not for the pool.
	rf.waitUntil(func() bool {
		var h []byte
		err := rf.db.pool.QueryRow(rf.ctx,
			`SELECT tx_hash FROM escrow_settlements WHERE settlement_id = $1`, settlementID).Scan(&h)
		return err == nil && len(h) == 32
	}, "the relay to record the submitted hash on the row")

	// The extrinsic is pending before the relay writes its hash, so poll for
	// the hash. The check is still that it is recorded before inclusion.
	var txHash []byte
	rf.waitUntil(func() bool {
		if err := rf.db.pool.QueryRow(rf.ctx,
			`SELECT tx_hash FROM escrow_settlements WHERE settlement_id = $1`, settlementID).Scan(&txHash); err != nil {
			t.Fatalf("read tx_hash: %v", err)
		}
		return len(txHash) == 32
	}, "the submitted hash to be recorded before inclusion")

	rf.chain.seal()
	rf.chain.finalize(rf.chain.tipNumber())
	wait()
	if status, _, _ := rf.settlementStatus(settlementID); status != settlementStatusFinalized {
		t.Fatalf("row status = %s, want finalized", status)
	}
}
