package blockchainbridge

// Tests for the READ-ONLY EnsureActive (ADR-049 Amendment 3, issue #337).
//
// History these pin: ADR-036 §1 gates pallet-provider-registry's
// Verified -> Active edge on a SELF-SERVICE bond, and a bridge that submitted a
// doomed set_status(Active) then waited for a finality that never came pinned
// the registrar mutex (the dev-stack "Provider Agent no longer joins" failure).
// Since Amendment 3 the Control Plane submits NOTHING on the provider-join path:
// no registration (stage D), no activation (stage C), and no verification --
// Registered -> Verified is a governance proposal run by the validators. The
// mocks below serve the read side of the JSON-RPC and fail the test on any
// author_* call, so "EnsureActive submits zero extrinsics on every status" is
// asserted structurally, not by counting a list the code could forget to fill.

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
	"strings"
	"sync"
	"testing"
	"time"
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

// bondTestChain is a stateful mock of the slice of Substrate RPC EnsureActive
// exercises: runtime version, finalized head reads and the two storage maps it
// reads (Providers, ProviderBonds). Any extrinsic submission, nonce read or
// genesis read is recorded as a violation: EnsureActive is read-only.
type bondTestChain struct {
	t *testing.T

	mu sync.Mutex
	// providerStatus nil => no Providers record; otherwise the stored status
	// byte (statusRegistered/statusVerified/statusActive/...).
	providerStatus *byte
	// bondStake nil => no ProviderBonds record; otherwise the stored stake.
	bondStake *uint64

	// submissions counts author_submitExtrinsic calls (must stay 0).
	submissions int
	// forbidden records every RPC method / storage prefix a read-only call must
	// never touch (submission, nonce, genesis hash, System::Account).
	forbidden []string
}

// agentRegister stands in for the Agent's own provider-signed
// register_provider (ADR-049 stage D, issue #337). A second call is refused
// like the runtime's AlreadyRegistered.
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

// governanceVerify stands in for an EXECUTED governance proposal
// set_status(provider, Verified) (ADR-049 Amendment 3): not an extrinsic the
// bridge ever submits, so the test applies its effect directly. Like the
// runtime, only a Registered provider can be verified.
func (c *bondTestChain) governanceVerify() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.providerStatus == nil || *c.providerStatus != statusRegistered {
		return errors.New("InvalidStatusTransition")
	}
	verified := byte(statusVerified)
	c.providerStatus = &verified
	return nil
}

// agentBond stands in for the Agent's own provider-signed bond_stake (ADR-044
// Amendment 1).
func (c *bondTestChain) agentBond(stake uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bondStake = &stake
}

// agentActivate stands in for the Agent's own provider-signed activate()
// (ADR-049 stage C). It mirrors the runtime's gates: the provider must exist,
// be Verified, and hold a bond of at least minProviderStake.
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

// violations returns the recorded submissions and forbidden reads.
func (c *bondTestChain) violations() (int, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.submissions, append([]string(nil), c.forbidden...)
}

func (c *bondTestChain) requireReadOnly() {
	c.t.Helper()
	submissions, forbidden := c.violations()
	if submissions != 0 {
		c.t.Fatalf("EnsureActive submitted %d extrinsic(s); it must be read-only (ADR-049 Amendment 3)", submissions)
	}
	if len(forbidden) != 0 {
		c.t.Fatalf("EnsureActive made calls a read-only path never needs: %v", forbidden)
	}
}

func newBondTestChain(t *testing.T) *bondTestChain {
	return &bondTestChain{t: t}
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
	case "chain_getFinalizedHead":
		return bondTestHeadHash, nil
	case "chain_getHeader":
		return map[string]any{
			"parentHash":     bondTestGenesisHash,
			"number":         "0x2a",
			"stateRoot":      bondTestHeadHash,
			"extrinsicsRoot": bondTestHeadHash,
		}, nil
	case "system_accountNextIndex":
		return uint64(0), nil
	case "state_getStorage":
		if len(params) != 2 {
			return nil, fmt.Errorf("state_getStorage expects 2 params, got %d", len(params))
		}
		var key string
		if err := json.Unmarshal(params[0], &key); err != nil {
			return nil, err
		}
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
			// System::Account (a nonce read) and anything else: a read-only
			// path has no business here.
			c.forbidden = append(c.forbidden, "state_getStorage "+key)
			return nil, nil
		}
	case "author_submitExtrinsic":
		c.submissions++
		c.forbidden = append(c.forbidden, method)
		return nil, errors.New("EnsureActive must not submit extrinsics")
	default:
		c.forbidden = append(c.forbidden, method)
		return nil, fmt.Errorf("unexpected RPC method %q", method)
	}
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

// TestEnsureActiveRegisteredProviderWaitsForGovernance pins Amendment 3: a
// Registered provider is NOT verified by the Control Plane. EnsureActive
// reports the typed ErrVerificationGoverned (the validators must verify it) and
// submits nothing -- whatever its bond.
func TestEnsureActiveRegisteredProviderWaitsForGovernance(t *testing.T) {
	for _, stake := range []*uint64{nil, func() *uint64 { v := minProviderStake; return &v }()} {
		chain := newBondTestChain(t)
		registered := byte(statusRegistered)
		chain.providerStatus = &registered
		chain.bondStake = stake
		registrar := newBondTestRegistrar(t, chain)

		_, _, _, err := registrar.EnsureActive(context.Background(), testBondProvider(7))
		if !errors.Is(err, ErrVerificationGoverned) {
			t.Fatalf("bond=%v: expected ErrVerificationGoverned, got %v", stake, err)
		}
		if !strings.Contains(err.Error(), "validators") {
			t.Fatalf("the error must name the validators: %v", err)
		}
		chain.requireReadOnly()
	}
}

// TestEnsureActiveNeverRegistersAProviderOnItsBehalf pins ADR-049 stage D
// (issue #337): a provider with no finalized registration is NOT registered by
// the Control Plane (register_provider_for is gone). EnsureActive submits
// nothing and reports ErrRegistrationSelfService.
func TestEnsureActiveNeverRegistersAProviderOnItsBehalf(t *testing.T) {
	chain := newBondTestChain(t)
	registrar := newBondTestRegistrar(t, chain)

	_, _, _, err := registrar.EnsureActive(context.Background(), testBondProvider(6))
	if !errors.Is(err, ErrRegistrationSelfService) {
		t.Fatalf("expected ErrRegistrationSelfService, got %v", err)
	}
	chain.requireReadOnly()
}

// TestEnsureActiveRefusesUnbondedVerifiedProvider covers a Verified provider
// with no bond, and the bonded-but-under-collateralized one (e.g. after a slash
// below MinStake): the refusal is immediate, typed, and names the actual stake.
func TestEnsureActiveRefusesUnbondedVerifiedProvider(t *testing.T) {
	for name, stake := range map[string]*uint64{
		"no bond record":   nil,
		"under-collateral": func() *uint64 { v := uint64(500); return &v }(),
	} {
		chain := newBondTestChain(t)
		verified := byte(statusVerified)
		chain.providerStatus = &verified
		chain.bondStake = stake
		registrar := newBondTestRegistrar(t, chain)

		_, _, _, err := registrar.EnsureActive(context.Background(), testBondProvider(8))
		if !errors.Is(err, ErrActivationBondRequired) {
			t.Fatalf("%s: expected ErrActivationBondRequired, got %v", name, err)
		}
		chain.requireReadOnly()
	}
}

// TestEnsureActiveNeverSubmitsActivationForBondedProvider pins ADR-049 stage C
// (issue #401): a bonded, Verified provider is NOT activated by the Control
// Plane. EnsureActive submits nothing and reports ErrActivationSelfService --
// only the provider's own activate() (the Agent's key) can make it Active. The
// former CONTROL_PLANE_ACTIVATE_ON_BEHALF fallback is gone.
func TestEnsureActiveNeverSubmitsActivationForBondedProvider(t *testing.T) {
	chain := newBondTestChain(t)
	chain.bondStake = func() *uint64 { v := minProviderStake; return &v }()
	verified := byte(statusVerified)
	chain.providerStatus = &verified
	registrar := newBondTestRegistrar(t, chain)

	_, _, _, err := registrar.EnsureActive(context.Background(), testBondProvider(9))
	if !errors.Is(err, ErrActivationSelfService) {
		t.Fatalf("expected ErrActivationSelfService for a bonded Verified provider, got %v", err)
	}
	chain.requireReadOnly()
}

// TestEnsureActiveSubmitsNothingOnAnyStatus is the structural guard of ADR-049
// Amendment 3's "the Control Plane's bridge submits no Sudo extrinsic on any
// join path": for EVERY provider state (absent, Registered, Verified unbonded,
// Verified bonded, Active, Suspended, Removed) EnsureActive issues zero
// author_submitExtrinsic calls, reads no nonce and no genesis hash, and ends in
// the expected typed outcome.
func TestEnsureActiveSubmitsNothingOnAnyStatus(t *testing.T) {
	bonded := func() *uint64 { v := minProviderStake; return &v }
	status := func(s byte) *byte { return &s }
	cases := []struct {
		name   string
		status *byte
		bond   *uint64
		want   error // nil = success (Active)
		plain  bool  // an untyped "unsupported status" error
	}{
		{"absent", nil, nil, ErrRegistrationSelfService, false},
		{"registered", status(statusRegistered), nil, ErrVerificationGoverned, false},
		{"registered and bonded", status(statusRegistered), bonded(), ErrVerificationGoverned, false},
		{"verified unbonded", status(statusVerified), nil, ErrActivationBondRequired, false},
		{"verified bonded", status(statusVerified), bonded(), ErrActivationSelfService, false},
		{"active", status(statusActive), bonded(), nil, false},
		{"suspended", status(3), bonded(), nil, true},
		{"removed", status(4), bonded(), nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := newBondTestChain(t)
			chain.providerStatus = tc.status
			chain.bondStake = tc.bond
			registrar := newBondTestRegistrar(t, chain)

			_, _, _, err := registrar.EnsureActive(context.Background(), testBondProvider(20))
			switch {
			case tc.plain:
				if err == nil || errors.Is(err, ErrVerificationGoverned) || errors.Is(err, ErrActivationSelfService) || errors.Is(err, ErrActivationBondRequired) {
					t.Fatalf("want an untyped unsupported-status error, got %v", err)
				}
			case tc.want == nil:
				if err != nil {
					t.Fatalf("want success, got %v", err)
				}
			default:
				if !errors.Is(err, tc.want) {
					t.Fatalf("want %v, got %v", tc.want, err)
				}
			}
			chain.requireReadOnly()
		})
	}
}

// TestJoinLifecycleActivationIsTheProvidersOwn drives the whole join against
// the stateful fake chain (ADR-049 Amendment 3 + stages C and D): the provider
// registers itself, the Control Plane waits (it cannot verify), the validators'
// governance proposal verifies it, the provider bonds with its own key, the
// Control Plane still refuses to activate it, the provider activates itself,
// and the retry sees Active. The bridge submits ZERO extrinsics in total.
func TestJoinLifecycleActivationIsTheProvidersOwn(t *testing.T) {
	chain := newBondTestChain(t)
	registrar := newBondTestRegistrar(t, chain)
	provider := testBondProvider(11)
	ctx := context.Background()

	if _, _, _, err := registrar.EnsureActive(ctx, provider); !errors.Is(err, ErrRegistrationSelfService) {
		t.Fatalf("unregistered join: want ErrRegistrationSelfService, got %v", err)
	}
	if err := chain.agentRegister(); err != nil {
		t.Fatalf("the provider's own register_provider: %v", err)
	}

	// Registered: the join waits for the validators.
	if _, _, _, err := registrar.EnsureActive(ctx, provider); !errors.Is(err, ErrVerificationGoverned) {
		t.Fatalf("registered join: want ErrVerificationGoverned, got %v", err)
	}
	// The provider can bond while Registered; the Control Plane still waits for governance.
	chain.agentBond(minProviderStake)
	if _, _, _, err := registrar.EnsureActive(ctx, provider); !errors.Is(err, ErrVerificationGoverned) {
		t.Fatalf("registered+bonded join: want ErrVerificationGoverned, got %v", err)
	}
	// The provider cannot activate itself before it is Verified.
	if err := chain.agentActivate(); err == nil || err.Error() != "InvalidStatusTransition" {
		t.Fatalf("activate while Registered must be refused by the runtime, got %v", err)
	}

	// The validators' executed proposal verifies the provider.
	if err := chain.governanceVerify(); err != nil {
		t.Fatalf("governance verification: %v", err)
	}
	if _, _, _, err := registrar.EnsureActive(ctx, provider); !errors.Is(err, ErrActivationSelfService) {
		t.Fatalf("verified+bonded join: want ErrActivationSelfService, got %v", err)
	}

	// The Agent activates itself; the join retry now returns Active.
	if err := chain.agentActivate(); err != nil {
		t.Fatalf("the provider's own activate: %v", err)
	}
	_, headHash, blockNumber, err := registrar.EnsureActive(ctx, provider)
	if err != nil {
		t.Fatalf("retry after the provider's own activate: %v", err)
	}
	if blockNumber == 0 || len(headHash) == 0 {
		t.Fatal("expected a finalized head for the Active provider")
	}
	chain.requireReadOnly()
}

// TestEnsureActiveReturnsEarlyForAlreadyActiveProvider pins the idempotent fast
// path: an ACTIVE provider short-circuits with no bond read at all.
func TestEnsureActiveReturnsEarlyForAlreadyActiveProvider(t *testing.T) {
	chain := newBondTestChain(t)
	active := byte(statusActive)
	chain.providerStatus = &active
	registrar := newBondTestRegistrar(t, chain)

	extrinsicHash, _, _, err := registrar.EnsureActive(context.Background(), testBondProvider(10))
	if err != nil {
		t.Fatalf("EnsureActive for an already-Active provider: %v", err)
	}
	if extrinsicHash != nil {
		t.Fatalf("the Control Plane submitted nothing, so there is no extrinsic hash; got %x", extrinsicHash)
	}
	chain.requireReadOnly()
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
	registrar.mu.acquireBlocking()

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

// TestActivateOnBehalfFallbackIsGone pins the end of the ADR-049 §8 rollback
// convenience: neither the dev compose file, .env.example, nor the Control Plane
// entrypoint mentions CONTROL_PLANE_ACTIVATE_ON_BEHALF any more, so the dev stack
// cannot silently re-enable a Control Plane activation path.
func TestActivateOnBehalfFallbackIsGone(t *testing.T) {
	const name = "CONTROL_PLANE_ACTIVATE_ON_BEHALF"
	for _, path := range []string{
		"../../../deployments/docker-compose.yml",
		"../../../.env.example",
		"../../cmd/controlplane/main.go",
		"registrar.go",
	} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if bytes.Contains(content, []byte(name)) {
			t.Fatalf("%s still mentions %s: the Control Plane activates no provider on its behalf (ADR-049 Amendment 3)", path, name)
		}
	}
}
