package blockchainbridge

// Regression tests for the dev-stack Provider Join failure (issue: "the
// Provider Agent no longer joins the network" on a fresh stack). Root cause
// chain these pin:
//
//   - ADR-036 §1 gates pallet-provider-registry's Verified -> Active edge on
//     a SELF-SERVICE bond (ProviderBonds[provider].stake >= MinStake). The
//     bridge account must never front that collateral, and the Agent's
//     ADR-044 §2 write set does not include bond_stake, so an unbonded
//     provider's set_status(Active) extrinsic can only ever be rejected
//     (InsufficientBondForActive).
//   - Before this fix, EnsureActive submitted that doomed extrinsic anyway
//     and then waited in waitForFinalizedStatus for an ACTIVE finality that
//     could never arrive: inline (CompleteJoin) it ran until the Agent's
//     RPC deadline killed it ("context canceled"), and the background
//     Reconciler -- on the never-cancelled server context -- polled forever
//     while holding the registrar mutex, so every later join attempt blocked
//     silently on Lock() with no log and no state change.
//
// The mocks below serve just enough JSON-RPC for EnsureActive's real read +
// submit path (same httptest discipline as registrar_tipbump_test.go) and
// assert the new bounded, typed, traceable behavior.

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
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	bondTestGenesisHash = "0x00000000000000000000000000000000000000000000000000000000000000aa"
	bondTestHeadHash    = "0x1111111111111111111111111111111111111111111111111111111111111111"
)

// The 32-byte pallet++item storage prefixes the mock dispatches on.
var (
	bondTestProvidersPrefix = append(twox128([]byte("ProviderRegistry")), twox128([]byte("Providers"))...)
	bondTestBondsPrefix     = append(twox128([]byte("ProviderRegistry")), twox128([]byte("ProviderBonds"))...)
)

// bondTestChain is a stateful mock of the slice of Substrate RPC
// EnsureActive exercises: runtime version, genesis/finalized head reads,
// the three storage maps it reads (Providers, ProviderBonds, System::Account
// for the nonce), and extrinsic submission (which records every call and can
// flip the provider's status once the Active transition is submitted, to
// stand in for finality).
type bondTestChain struct {
	t *testing.T

	mu sync.Mutex
	// providerStatus nil => no Providers record; otherwise the stored status
	// byte (statusRegistered/statusVerified/statusActive).
	providerStatus *byte
	// bondStake nil => no ProviderBonds record; otherwise the stored stake.
	bondStake *uint64
	// activateOnSubmit flips providerStatus to statusActive as soon as a
	// set_status(provider, statusActive) extrinsic is submitted.
	activateOnSubmit bool
	// applyLifecycle makes the mock apply the sudo-wrapped verification the
	// bridge still submits (set_status(Verified) -> Verified), standing in
	// for finality, so a test can drive a provider through its whole join.
	applyLifecycle bool

	submissions [][]byte
}

// agentRegister stands in for the Agent's own provider-signed
// register_provider (ADR-049 stage D, issue #337): not an extrinsic the bridge
// ever submits, so the test applies its effect directly. A second call is
// refused like the runtime's AlreadyRegistered.
func (c *bondTestChain) agentRegister() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.providerStatus != nil {
		return errors.New("AlreadyRegistered")
	}
	registered := byte(statusRegistered)
	c.providerStatus = &registered
	return nil
}

// agentBond stands in for the Agent's own provider-signed bond_stake (ADR-044
// Amendment 1): not an extrinsic the bridge ever submits, so the test applies
// its effect directly.
func (c *bondTestChain) agentBond(stake uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bondStake = &stake
}

// agentActivate stands in for the Agent's own provider-signed activate()
// (ADR-049 stage C). It mirrors the runtime's gates: the provider must exist,
// be Verified, and hold a bond of at least minProviderStake; otherwise it is
// refused and nothing changes.
func (c *bondTestChain) agentActivate() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.providerStatus == nil {
		return errors.New("ProviderNotFound")
	}
	if *c.providerStatus != statusVerified {
		return errors.New("InvalidStatusTransition")
	}
	if c.bondStake == nil || *c.bondStake < minProviderStake {
		return errors.New("InsufficientBondForActive")
	}
	active := byte(statusActive)
	c.providerStatus = &active
	return nil
}

func (c *bondTestChain) submissionCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.submissions)
}

func newBondTestChain(t *testing.T) *bondTestChain {
	return &bondTestChain{t: t}
}

func (c *bondTestChain) recordLocked(raw []byte) {
	// Caller holds c.mu.
	c.submissions = append(c.submissions, raw)
	if c.applyLifecycle {
		call := decodeBondTestCall(c.t, raw)
		switch {
		case call.setStatus != nil && *call.setStatus == statusVerified:
			verified := byte(statusVerified)
			c.providerStatus = &verified
		}
	}
	if c.activateOnSubmit {
		call := decodeBondTestCall(c.t, raw)
		if call.setStatus != nil && *call.setStatus == statusActive {
			active := byte(statusActive)
			c.providerStatus = &active
		}
	}
}

func (c *bondTestChain) handler() http.HandlerFunc {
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

func (c *bondTestChain) dispatch(method string, params []json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch method {
	case "state_getRuntimeVersion":
		return map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}, nil
	case "chain_getBlockHash":
		return bondTestGenesisHash, nil
	case "chain_getFinalizedHead":
		return bondTestHeadHash, nil
	case "chain_getHeader":
		return map[string]any{
			"parentHash":     bondTestGenesisHash,
			"number":         "0x2a",
			"stateRoot":      bondTestHeadHash,
			"extrinsicsRoot": bondTestHeadHash,
		}, nil
	case "state_getStorage":
		if len(params) != 2 {
			return nil, fmt.Errorf("state_getStorage expects 2 params, got %d", len(params))
		}
		var key string
		if err := json.Unmarshal(params[0], &key); err != nil {
			return nil, err
		}
		// Blake2_128Concat layout: the 32-byte pallet++item prefix identifies
		// the map, the trailing 32 bytes are the raw account key -- match on
		// the prefix (the mock serves one fixed provider account, whichever
		// one EnsureActive is driving) and recover the account from the tail.
		keyBytes, err := decodeHex(key)
		if err != nil || len(keyBytes) != 80 {
			return nil, fmt.Errorf("mock storage key has unexpected shape: %q", key)
		}
		var account [32]byte
		copy(account[:], keyBytes[48:])
		switch {
		case bytes.Equal(keyBytes[:32], bondTestProvidersPrefix):
			if c.providerStatus == nil {
				return nil, nil
			}
			record := make([]byte, 65)
			copy(record[:32], account[:])
			copy(record[32:64], account[:])
			record[64] = *c.providerStatus
			return "0x" + hex.EncodeToString(record), nil
		case bytes.Equal(keyBytes[:32], bondTestBondsPrefix):
			if c.bondStake == nil {
				return nil, nil
			}
			record := make([]byte, 9)
			binary.LittleEndian.PutUint64(record[:8], *c.bondStake)
			record[8] = 0 // BondStatus::Active
			return "0x" + hex.EncodeToString(record), nil
		default:
			// System::Account (nonce) and anything else: absent => nonce 0.
			return nil, nil
		}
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
		c.recordLocked(raw)
		hash := blake2b.Sum256(raw)
		return "0x" + hex.EncodeToString(hash[:]), nil
	default:
		return nil, fmt.Errorf("unexpected RPC method %q", method)
	}
}

// bondTestCall is the decoded shape of one submitted extrinsic's inner call.
type bondTestCall struct {
	sudo      bool
	pallet    byte
	callIndex byte
	// set_status(provider, status) payload, when callIndex == setStatusCallIndex.
	setStatusProvider *[32]byte
	setStatus         *byte
}

func decodeBondTestCall(t *testing.T, raw []byte) bondTestCall {
	t.Helper()
	_, lenOffset, err := decodeCompactUint(raw)
	if err != nil {
		t.Fatalf("decode extrinsic length prefix: %v", err)
	}
	body := raw[lenOffset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64 // version + signerType + account + sigType + signature
	if len(body) < fixedPrefix {
		t.Fatalf("extrinsic body shorter than its fixed-size prefix: %d bytes", len(body))
	}
	extra := body[fixedPrefix:]
	if len(extra) < 2 {
		t.Fatal("extrinsic body has no extra field")
	}
	// The era is MORTAL: 2 bytes (period/phase u16 LE), not the 1-byte
	// Immortal era this parser was written against on main -- #230/ADR-046
	// replaced CheckEra with CheckMortalEra (Immortal refused), so every
	// extrinsic the bridge signs carries the 2-byte era (the tip-bump
	// parser's era width, updated in the same PR). The rebased merge of
	// #303's test with the mortal signCall is exactly the "textually
	// clean != semantically clean" class the review's B1 named.
	afterEra := extra[2:]
	_, nonceLen, err := decodeCompactUint(afterEra)
	if err != nil {
		t.Fatalf("decode nonce from extra: %v", err)
	}
	_, tipLen, err := decodeCompactUint(afterEra[nonceLen:])
	if err != nil {
		t.Fatalf("decode tip from extra: %v", err)
	}
	call := body[fixedPrefix+2+nonceLen+tipLen:]
	var decoded bondTestCall
	if len(call) < 2 || call[0] != sudoPalletIndex || call[1] != sudoCallIndex {
		t.Fatalf("expected a sudo extrinsic, got call bytes %x", call)
	}
	decoded.sudo = true
	inner := call[2:]
	if len(inner) < 2 {
		t.Fatal("sudo payload shorter than pallet+call index")
	}
	decoded.pallet = inner[0]
	decoded.callIndex = inner[1]
	if decoded.pallet != providerRegistryPalletIndex {
		return decoded
	}
	switch decoded.callIndex {
	case setStatusCallIndex:
		if len(inner) < 2+32+1 {
			t.Fatalf("set_status payload too short: %d bytes", len(inner))
		}
		var provider [32]byte
		copy(provider[:], inner[2:34])
		status := inner[34]
		decoded.setStatusProvider = &provider
		decoded.setStatus = &status
	}
	return decoded
}

func newBondTestRegistrar(t *testing.T, chain *bondTestChain) *Registrar {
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

func testBondProvider(seed byte) [32]byte {
	var provider [32]byte
	for i := range provider {
		provider[i] = seed
	}
	return provider
}

// TestEnsureActiveRefusesUnbondedProviderWithTypedError reproduces the
// dev-stack failure's root cause: a registered but unbonded provider must NOT
// get a doomed set_status(Active) submission followed by an unbounded finality
// wait. Its Verified attestation is submitted (so the provider can bond and
// activate with its own key) and a typed ErrActivationBondRequired returned.
func TestEnsureActiveRefusesUnbondedProviderWithTypedError(t *testing.T) {
	chain := newBondTestChain(t)
	registered := byte(statusRegistered)
	chain.providerStatus = &registered
	registrar := newBondTestRegistrar(t, chain)
	provider := testBondProvider(7)

	_, _, _, err := registrar.EnsureActive(context.Background(), provider)
	if err == nil {
		t.Fatal("expected EnsureActive to refuse an unbonded provider")
	}
	if !errors.Is(err, ErrActivationBondRequired) {
		t.Fatalf("expected ErrActivationBondRequired, got %v", err)
	}

	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 1 {
		t.Fatalf("expected exactly 1 prerequisite submission (verify), got %d", len(chain.submissions))
	}
	verify := decodeBondTestCall(t, chain.submissions[0])
	if verify.callIndex != setStatusCallIndex || verify.setStatus == nil || *verify.setStatus != statusVerified {
		t.Fatalf("the submission is not set_status(Verified): %+v", verify)
	}
	for i, raw := range chain.submissions {
		call := decodeBondTestCall(t, raw)
		if call.setStatus != nil && *call.setStatus == statusActive {
			t.Fatalf("submission %d is the doomed set_status(Active) the bond gate must prevent", i)
		}
	}
}

// TestEnsureActiveNeverRegistersAProviderOnItsBehalf pins ADR-049 stage D
// (issue #337): a provider with no finalized registration is NOT registered by
// the Control Plane (register_provider_for is gone). EnsureActive submits
// nothing and reports ErrRegistrationSelfService -- the Agent's own
// register_provider is the only way in, whatever the rollback fallback says.
func TestEnsureActiveNeverRegistersAProviderOnItsBehalf(t *testing.T) {
	for _, onBehalf := range []bool{false, true} {
		chain := newBondTestChain(t)
		registrar := newBondTestRegistrar(t, chain)
		registrar.SetActivateOnBehalf(onBehalf)

		_, _, _, err := registrar.EnsureActive(context.Background(), testBondProvider(6))
		if !errors.Is(err, ErrRegistrationSelfService) {
			t.Fatalf("activateOnBehalf=%t: expected ErrRegistrationSelfService, got %v", onBehalf, err)
		}
		chain.mu.Lock()
		if len(chain.submissions) != 0 {
			t.Fatalf("activateOnBehalf=%t: the Control Plane must submit nothing for an unregistered provider, got %d submissions", onBehalf, len(chain.submissions))
		}
		chain.mu.Unlock()
	}
}

// TestEnsureActiveRefusesInsufficientBond covers the bonded-but-under-
// collateralized case (e.g. after a slash below MinStake): the provider is
// already Verified on-chain, so there is nothing to submit -- the refusal
// must be immediate and name the actual stake.
func TestEnsureActiveRefusesInsufficientBond(t *testing.T) {
	chain := &bondTestChain{t: t, bondStake: func() *uint64 { v := uint64(500); return &v }()}
	verified := byte(statusVerified)
	chain.providerStatus = &verified
	registrar := newBondTestRegistrar(t, chain)
	provider := testBondProvider(8)

	_, _, _, err := registrar.EnsureActive(context.Background(), provider)
	if !errors.Is(err, ErrActivationBondRequired) {
		t.Fatalf("expected ErrActivationBondRequired for stake 500 < %d, got %v", minProviderStake, err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 0 {
		t.Fatalf("expected no submissions for an already-Verified unbonded provider, got %d", len(chain.submissions))
	}
}

// TestEnsureActiveNeverSubmitsActivationForBondedProvider pins ADR-049 stage C
// (issue #401): a bonded, Verified provider is NOT activated by the Control
// Plane. EnsureActive submits nothing and reports ErrActivationSelfService --
// only the provider's own activate() (the Agent's key) can make it Active.
func TestEnsureActiveNeverSubmitsActivationForBondedProvider(t *testing.T) {
	chain := &bondTestChain{
		t:                t,
		bondStake:        func() *uint64 { v := minProviderStake; return &v }(),
		activateOnSubmit: true,
	}
	verified := byte(statusVerified)
	chain.providerStatus = &verified
	registrar := newBondTestRegistrar(t, chain)
	provider := testBondProvider(9)

	_, _, _, err := registrar.EnsureActive(context.Background(), provider)
	if !errors.Is(err, ErrActivationSelfService) {
		t.Fatalf("expected ErrActivationSelfService for a bonded Verified provider, got %v", err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 0 {
		t.Fatalf("the Control Plane must not submit the activation edge, got %d submissions", len(chain.submissions))
	}
}

// TestEnsureActiveRollbackFallbackActivatesABondedProvider pins the ADR-049 §8
// rollback convenience: with SetActivateOnBehalf(true) -- what the dev stack's
// chain_mode: off Agent needs, since it has no chain source to call activate()
// -- a Verified, bonded provider IS activated by the bridge, and an unbonded
// one is still refused (the runtime's bond gate, and the typed error, stay).
func TestEnsureActiveRollbackFallbackActivatesABondedProvider(t *testing.T) {
	chain := &bondTestChain{
		t:                t,
		bondStake:        func() *uint64 { v := minProviderStake; return &v }(),
		activateOnSubmit: true,
	}
	verified := byte(statusVerified)
	chain.providerStatus = &verified
	registrar := newBondTestRegistrar(t, chain)
	registrar.SetActivateOnBehalf(true)
	provider := testBondProvider(12)

	_, _, blockNumber, err := registrar.EnsureActive(context.Background(), provider)
	if err != nil {
		t.Fatalf("fallback activation of a bonded Verified provider: %v", err)
	}
	if blockNumber == 0 {
		t.Fatal("expected a finalized block number")
	}
	chain.mu.Lock()
	if len(chain.submissions) != 1 {
		t.Fatalf("expected exactly 1 submission (set_status Active), got %d", len(chain.submissions))
	}
	call := decodeBondTestCall(t, chain.submissions[0])
	chain.mu.Unlock()
	if call.setStatus == nil || *call.setStatus != statusActive {
		t.Fatalf("expected set_status(Active), got %+v", call)
	}

	// Unbonded: still refused with the typed bond error, nothing activated.
	unbonded := newBondTestChain(t)
	registeredStatus := byte(statusRegistered)
	unbonded.providerStatus = &registeredStatus
	registrar2 := newBondTestRegistrar(t, unbonded)
	registrar2.SetActivateOnBehalf(true)
	if _, _, _, err := registrar2.EnsureActive(context.Background(), testBondProvider(13)); !errors.Is(err, ErrActivationBondRequired) {
		t.Fatalf("fallback must not activate an unbonded provider, got %v", err)
	}
	unbonded.mu.Lock()
	defer unbonded.mu.Unlock()
	for i, raw := range unbonded.submissions {
		if c := decodeBondTestCall(t, raw); c.setStatus != nil && *c.setStatus == statusActive {
			t.Fatalf("submission %d activates an unbonded provider", i)
		}
	}
}

// TestJoinLifecycleActivationIsTheProvidersOwn drives the whole join against
// the stateful fake chain (ADR-049 stages C and D, issues #401 and #337): the
// provider registers itself, the Control Plane only attests it Verified, the
// provider bonds with its own key, the Control Plane then refuses to activate
// it, the provider activates itself, and the retry sees Active. The bridge
// submits exactly one extrinsic in total (set_status(Verified)): never a
// registration and never set_status(Active).
func TestJoinLifecycleActivationIsTheProvidersOwn(t *testing.T) {
	chain := &bondTestChain{t: t, applyLifecycle: true}
	registrar := newBondTestRegistrar(t, chain)
	provider := testBondProvider(11)
	ctx := context.Background()

	// 0. First join attempt: the provider has not registered itself; the bridge
	// registers nothing on its behalf and submits nothing.
	if _, _, _, err := registrar.EnsureActive(ctx, provider); !errors.Is(err, ErrRegistrationSelfService) {
		t.Fatalf("unregistered join: want ErrRegistrationSelfService, got %v", err)
	}
	if got := chain.submissionCount(); got != 0 {
		t.Fatalf("unregistered join: want no submissions, got %d", got)
	}
	if err := chain.agentRegister(); err != nil {
		t.Fatalf("the provider's own register_provider: %v", err)
	}

	// 1. The next attempt: the bridge attests the registered provider Verified,
	// then refuses for want of a bond. The provider is Verified on chain.
	if _, _, _, err := registrar.EnsureActive(ctx, provider); !errors.Is(err, ErrActivationBondRequired) {
		t.Fatalf("first join: want ErrActivationBondRequired, got %v", err)
	}
	if got := chain.submissionCount(); got != 1 {
		t.Fatalf("first join: want the verify submission only (1), got %d", got)
	}
	if chain.providerStatus == nil || *chain.providerStatus != statusVerified {
		t.Fatalf("first join: provider should be Verified on chain, got %v", chain.providerStatus)
	}

	// 2. The runtime refuses the provider's activate while it has no bond.
	if err := chain.agentActivate(); err == nil || err.Error() != "InsufficientBondForActive" {
		t.Fatalf("activate without a bond must be refused by the runtime gate, got %v", err)
	}

	// 3. The Agent bonds with its own key. The bridge still does not activate:
	// it reports the self-service wait and submits nothing.
	chain.agentBond(minProviderStake)
	if _, _, _, err := registrar.EnsureActive(ctx, provider); !errors.Is(err, ErrActivationSelfService) {
		t.Fatalf("bonded join: want ErrActivationSelfService, got %v", err)
	}
	if got := chain.submissionCount(); got != 1 {
		t.Fatalf("the bridge must submit nothing once the provider is Verified and bonded, got %d submissions", got)
	}

	// 4. The Agent activates itself; the join retry now returns Active with no
	// further submission.
	if err := chain.agentActivate(); err != nil {
		t.Fatalf("the provider's own activate: %v", err)
	}
	_, _, blockNumber, err := registrar.EnsureActive(ctx, provider)
	if err != nil {
		t.Fatalf("retry after the provider's own activate: %v", err)
	}
	if blockNumber == 0 {
		t.Fatal("expected a finalized block number for the Active provider")
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 1 {
		t.Fatalf("total bridge submissions = %d, want 1 (verify)", len(chain.submissions))
	}
	for i, raw := range chain.submissions {
		call := decodeBondTestCall(t, raw)
		if call.setStatus != nil && *call.setStatus == statusActive {
			t.Fatalf("submission %d is a Control Plane set_status(Active)", i)
		}
	}
}

// TestEnsureActiveReturnsEarlyForAlreadyActiveProvider pins the existing
// idempotent fast path: an ACTIVE provider short-circuits with no
// submissions and no bond read at all.
func TestEnsureActiveReturnsEarlyForAlreadyActiveProvider(t *testing.T) {
	chain := newBondTestChain(t)
	active := byte(statusActive)
	chain.providerStatus = &active
	// No bond record: irrelevant once the provider is already Active, and
	// the early return must not read one.
	registrar := newBondTestRegistrar(t, chain)
	provider := testBondProvider(10)

	_, _, _, err := registrar.EnsureActive(context.Background(), provider)
	if err != nil {
		t.Fatalf("EnsureActive for an already-Active provider: %v", err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submissions) != 0 {
		t.Fatalf("expected no submissions for an already-Active provider, got %d", len(chain.submissions))
	}
}

// TestRegistrarLockRespectsContext is the "subsequent attempts leave no
// trace" fix at the mutex level: while one registration holds r.mu, a later
// caller with a cancelled (or short-deadlined) context must leave promptly
// with ctx.Err() instead of parking on sync.Mutex.Lock() forever.
func TestRegistrarLockRespectsContext(t *testing.T) {
	chain := newBondTestChain(t)
	registrar := newBondTestRegistrar(t, chain)

	// No t.Cleanup here: the test deliberately unlocks mid-body, and a
	// second unlock would panic. Each test owns its own Registrar, so a
	// t.Fatalf mid-body cannot corrupt another test's mutex.
	registrar.mu.Lock()

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := registrar.lock(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("lock with a cancelled context = %v, want context.Canceled", err)
	}

	shortDeadline, cancelDeadline := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelDeadline()
	start := time.Now()
	if err := registrar.lock(shortDeadline); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock with an exceeded deadline = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("lock waited %v despite the deadline -- it did not respect the context", elapsed)
	}

	registrar.mu.Unlock()
	if err := registrar.lock(context.Background()); err != nil {
		t.Fatalf("lock on a free mutex = %v, want nil", err)
	}
	registrar.mu.Unlock()
}

// TestDevStackEnablesTheActivationRollbackFallback is the regression guard for
// the break PR #405 introduced: the default dev stack's Agent (chain_mode: off,
// no chain source) cannot sign its own activate(), so the compose control-plane
// service MUST turn the bridge's rollback fallback on, under the exact name the
// Control Plane reads. Renaming either side alone fails here instead of
// leaving every dev join looping on the self-activation precondition.
func TestDevStackEnablesTheActivationRollbackFallback(t *testing.T) {
	const name = "CONTROL_PLANE_ACTIVATE_ON_BEHALF"
	compose, err := os.ReadFile("../../../deployments/docker-compose.yml")
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	if !bytes.Contains(compose, []byte(name+`: "true"`)) {
		t.Fatalf("deployments/docker-compose.yml must set %s: \"true\" on the control-plane service (ADR-049 §8 rollback convenience)", name)
	}
	mainGo, err := os.ReadFile("../../cmd/controlplane/main.go")
	if err != nil {
		t.Fatalf("read cmd/controlplane/main.go: %v", err)
	}
	if !bytes.Contains(mainGo, []byte(`os.Getenv("`+name+`")`)) {
		t.Fatalf("cmd/controlplane/main.go no longer reads %s", name)
	}
}
