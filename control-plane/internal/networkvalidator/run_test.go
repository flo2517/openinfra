package networkvalidator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"golang.org/x/crypto/blake2b"
)

func marshalPKCS8(privateKey ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// fakeChain is a minimal Substrate JSON-RPC server implementing exactly
// the methods Run()'s tick and Registrar.SubmitDirect need, enough to
// drive one real end-to-end pass of the loop: derive round -> read
// ActiveValidatorSet -> enumerate providers -> (for an assigned provider)
// submit_evidence -> (later) close_round. It is intentionally a fake
// server, not a mock of individual Go methods, so this test exercises
// the real RPCClient/Registrar HTTP+SCALE code paths end to end, the
// same spirit as challenge_test.go's fakeAgentServer exercising the real
// wire format rather than stubbing it away.
type fakeChain struct {
	mu             sync.Mutex
	blockNumber    uint64
	activeSetSCALE []byte
	providerKeys   []string
	// roundSeedHex is the value state_getStorage answers with for the
	// RoundSeed key (ADR-047 §2's per-round committee seed, owner review
	// PR #308): empty = an unseeded round -- the chain's own pre-§2
	// fallback state (round 0; the round in progress at the mechanism's
	// upgrade), which the daemon mirrors by passing Committee a nil seed.
	roundSeedHex string
	// roundSetSCALE answers the RoundValidators key; nil = no stored set,
	// so the daemon falls back to activeSetSCALE.
	roundSetSCALE  []byte
	submittedCalls [][]byte // decoded call bytes (pallet_index, call_index, ...) per accepted extrinsic
	// What the Rounds and Evidence maps answer, for every key: whether the
	// round is closed, and who has a submission on chain.
	roundClosed bool
	evidenceBy  [][32]byte
	// closeLands marks the round closed as soon as a close_round arrives.
	closeLands bool
}

func (f *fakeChain) handler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     uint64          `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	result, rpcErr := f.dispatch(req.Method, req.Params)
	response := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if rpcErr != nil {
		response["error"] = map[string]any{"code": -32000, "message": rpcErr.Error()}
	} else {
		response["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

var fixedHashHex = "0x" + hex.EncodeToString(make([]byte, 32))

func (f *fakeChain) dispatch(method string, params json.RawMessage) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch method {
	case "state_getRuntimeVersion":
		// specVersion 35, transactionVersion 22: measured call weights.
		// specVersion 34, transactionVersion 22: ADR-049 Amendment 6 (keys).
		// specVersion 33, transactionVersion 21: finality-recovery build feature.
		// specVersion 32, transactionVersion 21: ADR-045 Amendment 7 (cancel).
		// specVersion 31, transactionVersion 20: ADR-049 Amendment 4.
		// specVersion 30, transactionVersion 19: ADR-047 Amendment 3.
		// specVersion 29, transactionVersion 18: ADR-029 Amendment 1 (escrow).
		// Before that, specVersion 28, transactionVersion 17, not 27/16: audit #341
		// (pallet-reputation's three extrinsics removed).
		// Before that, specVersion 27, transactionVersion 16, not 26/16: issue #337 (ADR-049
		// Amendment 3: provider verification by governance, StatusOrigin
		// deleted -- a runtime/storage-semantics change, no call encoding change).
		// Before that, specVersion 26, transactionVersion 16, not 25/15: issue #337 (ADR-045
		// Amendment 2: pallet-lease's root-gated update_lease_state is retired, call_index
		// 1 never reused, and the signed activate_lease/expire_lease/dispute_lease/
		// resolve_lease_dispute join -- a call-space change).
		// Before that, specVersion 25, transactionVersion 15, not 24/14: issue #337 (ADR-049
		// §2 slice 2: provider-registry loses `register_provider_for`).
		// Before that, specVersion 24, transactionVersion 14, not 23/13: issue #337 (ADR-049
		// §2 slice 1: resource-market loses its three root-gated `_for` calls).
		// Before that, specVersion 23, transactionVersion 13, not 22/13: issue #336 (ADR-049
		// stage D part 1: governance-only upgrades; no call re-encoded).
		// Before that, specVersion 22, transactionVersion 13, not 21/12: issue #335 (ADR-049
		// stage C: provider-registry gains the self-service `activate` call).
		// Before that, specVersion 21, transactionVersion 12, not 20/12: issue #334 (ADR-049
		// stage B: five origins become governance-OR-root, no call re-encoded).
		// Before that, specVersion 20, transactionVersion 12, not 19/11: issue #333
		// (ADR-049 §1/§8 stage A) adds the inert pallet-governance at pallet
		// index 21 (new calls, so transaction_version moves 11 -> 12, and
		// spec_version 19 -> 20). Before that, specVersion 19, transactionVersion 11,
		// not 18/10: issue #231 slice 6/6 (calculate_reward and RewardOrigin removed;
		// a call removal moves transaction_version). Before that, specVersion 18,
		// transactionVersion 10, not 17/9: issue #231
		// (ADR-047 §4 + Amendment 1 + Amendment 2 -- settle_provider_reward,
		// slice 3/6 of #231's plan) gives pallet-rewards the permissionless
		// settle_provider_reward (a NEW call encoding joins the chain's call
		// space, so transaction_version moves 9 -> 10 under #255's rule) and
		// pallet-escrow's EscrowRecord the last_period_end_block field (a
		// storage-layout change shipped with the versioned
		// MigrateEscrowPeriodBlock, VersionedMigration<1,2>), so spec_version
		// moves 17 -> 18. Full rationale in blockchainbridge/registrar.go's
		// supportedSpecVersion comment.
		//
		// specVersion 17, transactionVersion 9, not 16/8: issue #231
		// (ADR-047 §3 -- remove root-issued challenges, slice 2/6 of
		// #231's plan) removes pallet-availability's issue_challenge
		// (call_index 1) and submit_response (call_index 2) calls and
		// their storage -- the call REMOVALS change the chain's call
		// encoding, so transaction_version moves 8 -> 9 under #255's
		// rule (submit_proof keeps call_index 3: the hole is not a
		// renumbering), and the storage/call/event/error/config change
		// moves spec_version 16 -> 17. Full rationale in
		// blockchainbridge/registrar.go's supportedSpecVersion comment.
		//
		// Now specVersion 16, transactionVersion 8, not 15/8: issue #231
		// (ADR-047 §2 -- RoundSeed, slice 1/6 of #231's plan) gives
		// pallet-network-validator the per-round committee seed (the
		// RoundSeed storage map, the on_initialize hook that writes
		// parent_hash at each round's first block and prunes it after
		// the closing window, and committee()'s draw folding the seed
		// in) -- a storage + logic change with NO call-encoding change,
		// so transaction_version stays 8 under #255's rule. Full
		// rationale in blockchainbridge/registrar.go's
		// supportedSpecVersion comment.
		//
		// Now specVersion 15, transactionVersion 8, not 14/7: issue #230
		// (ADR-046 -- transaction fees and anti-spam) wired
		// pallet-transaction-payment (ChargeTransactionPayment replaces
		// ChargeTip; fees burned), made the era MORTAL-only
		// (CheckMortalEra), added the §3 deposits + §4 pending bound,
		// and the §2 duty refunds -- the extension's identity change
		// moves transaction_version under #255's rule, the runtime-code
		// changes move spec_version. Renumbered at integration per the
		// owner's 2026-12-09 directive: #295 (the escrow legacy
		// quarantine) landed the 13/6 -> 14/7 bump first, so this PR
		// takes main+1 = 15/8 -- full rationale in
		// blockchainbridge/registrar.go's supportedSpecVersion comment.
		//
		// Now specVersion 14, transactionVersion 7, not 13/6: issue #271
		// (escrow legacy quarantine replaces #269's panic-gate) makes
		// pallet-escrow gain the LegacyQuarantine map and the
		// DisputeOrigin-gated release_quarantined_escrow call (call_index
		// 9) -- a call-space change, so transaction_version moves 6 -> 7
		// (#255's rule), and the migration-carrying storage change moves
		// spec_version 13 -> 14. #296 (ADR-045 slice 2) merged first
		// (owner, 2026-12-09), and this PR's own body carried the
		// coordination clause -- "whichever PR merges second renumbers
		// to main+1 and re-syncs the four constants". Full rationale in
		// blockchainbridge/registrar.go's supportedSpecVersion comment.
		// blockchainbridge's supportedSpecVersion/supportedTransactionVersion
		// guards were updated in the same change, and this fake chain's
		// values need to stay in sync with those guards for the fake to
		// model a real, accepted chain response rather than a rejected
		// one -- exactly the same reasoning that already applied to the
		// specVersion-3-not-2 fix for #37, the 5/2 sync for #218, the
		// 6/3 sync for #248/#263, the 7/4 sync for #255, the 8/4 sync
		// for #240, the 9/4 sync for #249, the 10/4 sync for #252, the
		// 11/4 sync for #285, the 12/5 sync for #229 slice 1, the 13/6
		// sync for #229 slice 2, the 14/7 sync for #271, the 15/8 sync
		// for #230, the 16/8 sync for #231 slice 1, the 17/9 sync for
		// #231 slice 2 (ADR-047 §3), and the 18/10 sync for #231 slice 3
		// (ADR-047 §4 -- settle_provider_reward), and the 20/12 sync for #333
		// (ADR-049 stage A -- the inert pallet-governance).
		return map[string]any{"specVersion": 49, "transactionVersion": 30}, nil
	case "chain_getBlockHash":
		return fixedHashHex, nil
	case "chain_getFinalizedHead":
		return fixedHashHex, nil
	case "chain_getHeader":
		return map[string]any{
			"parentHash": fixedHashHex, "number": fmt.Sprintf("0x%x", f.blockNumber),
			"stateRoot": fixedHashHex, "extrinsicsRoot": fixedHashHex,
		}, nil
	case "state_getStorage":
		var args []string
		_ = json.Unmarshal(params, &args)
		key := args[0]
		decoded, err := hex.DecodeString(key[2:])
		if err != nil {
			return nil, err
		}
		roundSetPrefix := hex.EncodeToString(append(blockchainbridge.Twox128([]byte("NetworkValidator")), blockchainbridge.Twox128([]byte("RoundValidators"))...))
		if strings.HasPrefix(key[2:], roundSetPrefix) {
			if f.roundSetSCALE == nil {
				return nil, nil
			}
			return "0x" + hex.EncodeToString(f.roundSetSCALE), nil
		}
		switch len(decoded) {
		case 32: // ActiveValidatorSet: twox128(pallet)+twox128(item), no map key
			return "0x" + hex.EncodeToString(f.activeSetSCALE), nil
		case 48: // RoundSeed (ADR-047 §2): twox128(pallet)+twox128(item)+twox64(round)+round -- the only 48-byte key this loop reads; empty roundSeedHex = an unseeded round (null = absent slot)
			if f.roundSeedHex == "" {
				return nil, nil
			}
			return f.roundSeedHex, nil
		case 105: // Rounds or Evidence: prefix(32)+hash(16)+account(32)+hash(8)+round(8)+hash(8)+dimension(1)
			if bytes.HasPrefix(decoded, storagePrefix("NetworkValidator", "Rounds")) {
				if !f.roundClosed {
					return nil, nil
				}
				return "0x" + hex.EncodeToString(make([]byte, 17)), nil // a RoundResult, status Final
			}
			return "0x" + hex.EncodeToString(scaleEncodeSubmissions(f.evidenceBy)), nil
		case 80: // System::Account map entry: prefix(32)+hash(16)+account(32)
			return "0x00000000", nil // 4-byte nonce = 0
		default:
			return nil, fmt.Errorf("fakeChain: unexpected storage key length %d", len(decoded))
		}
	case "state_getKeysPaged":
		return f.providerKeys, nil
	case "system_accountNextIndex":
		// The daemon signs with the pool's next nonce; this fake's stays 0.
		return 0, nil
	case "author_submitExtrinsic":
		var args []string
		_ = json.Unmarshal(params, &args)
		extrinsicHex := args[0]
		extrinsic, err := hex.DecodeString(extrinsicHex[2:])
		if err != nil {
			return nil, err
		}
		// Fixed body shape for this test's single-signer, nonce-always-0,
		// tip-always-0 scenario (documented in the package test file): a
		// 2-byte compact length prefix, then [0x84,0]+account(32)+[0]+
		// sig(64)+extra(4), then the call itself. extra is 4 bytes, not
		// 3: ADR-046/#230 made the era MORTAL -- a 2-byte period/phase
		// u16 LE (the runtime refuses Immortal outright, CheckMortalEra)
		// -- ++ compact(nonce=0, 1 byte) ++ compact(tip=0, 1 byte).
		// (ADR-032 had appended ChargeTip's Compact<u64> tip as a third
		// extra field; ADR-046 Sec1 kept the tip's wire format -- the
		// extension's identity changed, the bytes did not.)
		const fixedHeaderLen = 2 + 32 + 1 + 64 + 4
		if len(extrinsic) < 2+fixedHeaderLen {
			return nil, fmt.Errorf("fakeChain: extrinsic too short (%d bytes)", len(extrinsic))
		}
		call := append([]byte{}, extrinsic[2+fixedHeaderLen:]...)
		f.submittedCalls = append(f.submittedCalls, call)
		if f.closeLands && len(call) >= 2 && call[0] == 16 && call[1] == 6 {
			f.roundClosed = true
		}
		digest := blake2b.Sum256(extrinsic)
		return "0x" + hex.EncodeToString(digest[:]), nil
	default:
		return nil, fmt.Errorf("fakeChain: unhandled method %q", method)
	}
}

func (f *fakeChain) calls() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte{}, f.submittedCalls...)
}

// advancePastRoundEnd moves the fake chain's finalized head far enough into
// the next round for every one of three close turns to have come (the loop's RoundLength is 100 throughout these
// tests) AND clears the provider list, in one locked step: no poll tick
// can then observe the intermediate state and start work for the new
// round, which would add evidence submissions the test's exact-count
// assertions do not expect. ADR-047 §1 (issue #240): close_round is only
// admitted once the round has ended, so tests exercising the close path
// must move the head across the boundary -- this is how.
func (f *fakeChain) advancePastRoundEnd() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blockNumber = (f.blockNumber/100+1)*100 + 2*DefaultCloseTurnBlocks
	// Empty, NOT nil: a nil slice marshals to JSON null, which
	// RPCClient.call (the non-nullable variant stateGetKeysPaged uses)
	// rejects as "returned no result" -- every tick would then error out
	// before reaching attemptPendingCloses, and the test would measure a
	// fake-chain bug instead of the close gate.
	f.providerKeys = []string{}
}

// countCloseCalls counts close_round extrinsics (pallet index 16, call
// index 6) seen by the fake chain.
func countCloseCalls(chain *fakeChain) int {
	count := 0
	for _, call := range chain.calls() {
		if len(call) >= 2 && call[0] == 16 && call[1] == 6 {
			count++
		}
	}
	return count
}

// scaleEncodeAccountIdVec builds a BoundedVec<AccountId32, _> SCALE
// encoding (compact length prefix + raw 32-byte accounts), matching what
// decodeAccountIdVec in blockchainbridge/networkvalidator.go expects.
func scaleEncodeAccountIdVec(accounts [][32]byte) []byte {
	// All test scenarios use well under 64 accounts, so the single-byte
	// compact-length mode (value<<2) always applies.
	out := []byte{byte(len(accounts) << 2)}
	for _, a := range accounts {
		out = append(out, a[:]...)
	}
	return out
}

func buildProviderStorageKeyHex(provider [32]byte) string {
	// decodeProviderAccountFromKey only checks total length (80 bytes)
	// and reads the trailing 32 bytes -- the leading 48 bytes' exact
	// content is irrelevant to this test.
	key := make([]byte, 48)
	key = append(key, provider[:]...)
	return "0x" + hex.EncodeToString(key)
}

// startValidatorLoop wires a full validator loop against a fake chain and
// a real loopback Agent, and starts it. Shared by the end-to-end tests so
// they differ only in the fake Agent they are given -- which is the whole
// variable under test between "the provider declared a capacity" and "it
// did not" -- plus an optional configure callback for tests that need to
// override a LoopConfig field (e.g. UnscoredRetryInterval) beyond the
// fast-but-otherwise-default values set below.
func startValidatorLoop(t *testing.T, fake *fakeAgentServer, configure ...func(*LoopConfig)) (*fakeChain, context.CancelFunc, chan error) {
	t.Helper()
	_, validatorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate validator key: %v", err)
	}
	var self [32]byte
	copy(self[:], validatorPriv.Public().(ed25519.PublicKey))

	// The provider's account is the Agent's own key, as on the chain: the dashboard names that key, and the
	// challenge dials it only when the chain gives the same key for the account.
	provider := [32]byte(fake.privateKey.Public().(ed25519.PublicKey))
	// A single-member active set guarantees Committee() selects self
	// regardless of the blake2 seed (see blockchainbridge.Committee):
	// with exactly one candidate, index := seed % 1 == 0 always.
	chain := &fakeChain{
		blockNumber:    4200, // round 42 at the test's RoundLength of 100
		activeSetSCALE: scaleEncodeAccountIdVec([][32]byte{self}),
		providerKeys:   []string{buildProviderStorageKeyHex(provider)},
		// Two other validators' submissions make a quorum with our own.
		evidenceBy: [][32]byte{self, fill32(0x01), fill32(0x02)},
	}
	chainServer := httptest.NewServer(http.HandlerFunc(chain.handler))
	t.Cleanup(chainServer.Close)

	harness := startTestAgentHarness(t, fake)
	t.Cleanup(harness.close)

	rpc, err := blockchainbridge.NewRPCClient(chainServer.URL, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("new RPC client: %v", err)
	}
	registrar := loadRegistrarFromPrivateKey(t, rpc, validatorPriv)

	resolver, err := NewEndpointResolver(harness.dashboard.URL)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}
	clientCert, err := registrar.ClientIdentity()
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	challenger := NewChallengeClient(ChallengeClientConfig{
		AllowPrivateEndpoints: true, // the test agent listens on loopback
		Resolver:              resolver,
		ClientCertificate:     clientCert,
		DialTimeout:           2 * time.Second,
		ChallengeTimeout:      2 * time.Second,
	})
	// The chain has been read and lists no key for the provider, so its key is its account: the key the dashboard names.
	challenger.SetSigningKeys(blockchainbridge.LiveList{Head: 1})

	ctx, cancel := context.WithCancel(context.Background())
	cfg := LoopConfig{
		Chain:      rpc,
		Registrar:  registrar,
		Challenger: challenger,

		RoundLength:       RoundLength(100),
		PollInterval:      30 * time.Millisecond,
		CloseAttemptDelay: 60 * time.Millisecond,
		MaxCloseAttempts:  2,
		// Fast enough that it never blocks TestRunSubmitsNothingForAn-
		// UnscorableNetworkDimension's default assertion (several rounds
		// of probes inside a ~3s budget at a 30ms poll interval); a test
		// that specifically wants to exercise the backoff itself
		// overrides this via configure.
		UnscoredRetryInterval: 10 * time.Millisecond,
		Logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, apply := range configure {
		apply(&cfg)
	}

	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg)
	}()
	return chain, cancel, done
}

// countEvidenceCalls counts submit_evidence extrinsics (pallet index 16,
// call index 5) seen by the fake chain.
func countEvidenceCalls(chain *fakeChain) int {
	count := 0
	for _, call := range chain.calls() {
		if len(call) >= 2 && call[0] == 16 && call[1] == 5 {
			count++
		}
	}
	return count
}

func TestRunEndToEndSubmitsEvidenceThenAttemptsCloseRound(t *testing.T) {
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	// A declared capacity low enough that any real loopback measurement
	// clears the tolerance. It has to be declared at all: an undeclared
	// capacity is now explicitly unscored rather than an automatic pass,
	// so leaving it at 0 would make this end-to-end test submit four
	// dimensions instead of five and stop covering the Network path.
	// TestRunSubmitsNothingForAnUnscorableNetworkDimension covers the
	// undeclared case on purpose.
	fake := &fakeAgentServer{privateKey: agentPriv, declaredIngressMbps: 1, declaredEgressMbps: 1}
	chain, cancel, done := startValidatorLoop(t, fake)
	defer cancel()

	// Wait for every dimension's evidence (call_index 5) to have been
	// submitted for the round the fake chain is parked in.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && countEvidenceCalls(chain) < len(Dimensions) {
		time.Sleep(10 * time.Millisecond)
	}

	// ADR-047 §1 (issue #240): the pallet rejects close_round for a round
	// that has not ended, and the loop must not burn its bounded retry
	// budget on calls the chain is now guaranteed to reject either (see
	// attemptPendingCloses). Well past CloseAttemptDelay (60ms in this
	// test's config), with the head still inside the evidenced round, no
	// close_round (call_index 6) may have been submitted at all.
	time.Sleep(300 * time.Millisecond)
	if got := countCloseCalls(chain); got != 0 {
		t.Errorf("close_round called %d times while the round was still running, want 0: close attempts must wait for the round boundary (ADR-047 §1)", got)
	}

	// Cross the round boundary -- the first block of the next round, with
	// the provider list cleared so the new round starts no fresh work. The
	// close attempt for the evidenced round is now admitted.
	chain.advancePastRoundEnd()

	deadline = time.Now().Add(3 * time.Second)
	var sawClose bool
	for time.Now().Before(deadline) {
		if countCloseCalls(chain) > 0 {
			sawClose = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	if !sawClose {
		t.Error("expected at least one close_round attempt once the round had ended")
	}

	// Exactly one submit_evidence per dimension (5 dimensions), never
	// re-submitted across ticks or across the round boundary -- the
	// in-memory `done` map must prevent duplicates within this process's
	// lifetime, and advancePastRoundEnd clears the providers so the next
	// round cannot legitimately add more.
	evidenceCount := countEvidenceCalls(chain)
	if evidenceCount != len(Dimensions) {
		t.Errorf("submit_evidence called %d times, want exactly %d (once per dimension, never re-submitted)", evidenceCount, len(Dimensions))
	}

	// ADR-015: the Network dimension's evidence must come from
	// MeasureBandwidth calls, never a SolveChallenge(TYPE_NETWORK) call --
	// and every other dimension must still go through SolveChallenge
	// exactly once, unchanged. ADR-025 §1 then made the Network dimension
	// multi-probe: one round now issues DefaultBandwidthProbesPerRound
	// MeasureBandwidth calls (scored on their minimum), not one.
	fake.mu.Lock()
	measureBandwidthCalls := fake.measureBandwidthCalls
	solveChallengeTypes := append([]agentv1.SolveChallengeRequest_Type{}, fake.solveChallengeTypes...)
	fake.mu.Unlock()

	if measureBandwidthCalls != DefaultBandwidthProbesPerRound {
		t.Errorf("MeasureBandwidth called %d times, want exactly %d (ADR-025 §1's per-round probe count)", measureBandwidthCalls, DefaultBandwidthProbesPerRound)
	}
	wantSolveChallengeTypes := map[agentv1.SolveChallengeRequest_Type]int{
		agentv1.SolveChallengeRequest_TYPE_COMPUTE:      1,
		agentv1.SolveChallengeRequest_TYPE_STORAGE:      1,
		agentv1.SolveChallengeRequest_TYPE_AVAILABILITY: 1,
		agentv1.SolveChallengeRequest_TYPE_RELIABILITY:  1,
	}
	gotSolveChallengeTypes := map[agentv1.SolveChallengeRequest_Type]int{}
	for _, solveChallengeType := range solveChallengeTypes {
		gotSolveChallengeTypes[solveChallengeType]++
	}
	for solveChallengeType, wantCount := range wantSolveChallengeTypes {
		if gotSolveChallengeTypes[solveChallengeType] != wantCount {
			t.Errorf("SolveChallenge(%s) called %d times, want %d", solveChallengeType, gotSolveChallengeTypes[solveChallengeType], wantCount)
		}
	}
	if count := gotSolveChallengeTypes[agentv1.SolveChallengeRequest_TYPE_NETWORK]; count != 0 {
		t.Errorf("SolveChallenge(TYPE_NETWORK) called %d times, want 0 -- the Network dimension must use MeasureBandwidth instead (ADR-015)", count)
	}
}

// TestRunEndToEndHandlesAFullAgentPartitionWithoutHangingOrHotLooping is
// the loop-level network-partition case (issue #73): the Agent is
// unreachable for the whole run, on every dimension, not just the Network
// one. This must resolve the same way any other reachable-but-failing
// challenge does -- one failing evidence submission per dimension, marked
// done so it is never retried within this round -- rather than hanging
// (ctx cancellation must still return promptly) or hot-looping (retrying
// the same unreachable Agent on every single poll tick forever).
func TestRunEndToEndHandlesAFullAgentPartitionWithoutHangingOrHotLooping(t *testing.T) {
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	// Declared capacity makes the Network dimension judgeable too -- a
	// partition must be scored as a genuine failure there as everywhere
	// else, not conflated with Unscored (see TestMeasureBandwidthReports-
	// FailureForUnreachableAgent's same assertion at the unit level).
	fake := &fakeAgentServer{
		privateKey:                   agentPriv,
		declaredIngressMbps:          1,
		declaredEgressMbps:           1,
		advertiseUnreachableEndpoint: true,
	}
	chain, cancel, done := startValidatorLoop(t, fake)
	defer cancel()

	// Every dimension resolves to a failing evidence submission (marked
	// done, never retried), but the wait budget has to be generous: each
	// dimension's dial attempt against the closed port isn't rejected
	// instantly -- grpc-go's WithBlock dial keeps retrying with backoff
	// for the full DialTimeout (startValidatorLoop's 2s) before giving
	// up, and tick() drives all 5 dimensions sequentially within one
	// tick, so the first tick alone can take up to ~5*2s in the worst
	// case.
	// 25s budget: the loop below exits the moment every dimension is
	// evidenced, so this only matters as slack for a loaded/throttled
	// runner where dial attempts run slower than nominal -- it does not
	// slow down the happy path, which finishes in ~10s regardless.
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) && countEvidenceCalls(chain) < len(Dimensions) {
		time.Sleep(10 * time.Millisecond)
	}
	firstRoundCount := countEvidenceCalls(chain)
	if firstRoundCount != len(Dimensions) {
		t.Errorf("submit_evidence called %d times, want %d: even a fully unreachable Agent must be evidenced as a failing score for every dimension, not silently skipped", firstRoundCount, len(Dimensions))
	}

	// Not a hot loop: once every dimension is marked done, further poll
	// ticks (30ms cadence) must not keep re-submitting evidence for a
	// round that is already fully evidenced.
	time.Sleep(300 * time.Millisecond)
	if got := countEvidenceCalls(chain); got != firstRoundCount {
		t.Errorf("submit_evidence called %d times after settling, want unchanged at %d: an unreachable Agent must not be retried once its dimensions are already done", got, firstRoundCount)
	}

	cancel()
	select {
	case runErr := <-done:
		if runErr != context.Canceled {
			t.Errorf("Run returned %v, want context.Canceled", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancellation -- a full Agent partition must not hang the loop")
	}

	// The harness's real grpc server was never actually reached: the
	// advertised endpoint is a closed port, so every attempt fails at
	// dial, not inside a MeasureBandwidth/SolveChallenge call.
	fake.mu.Lock()
	measureBandwidthCalls := fake.measureBandwidthCalls
	fake.mu.Unlock()
	if measureBandwidthCalls != 0 {
		t.Errorf("measureBandwidthCalls = %d, want 0: the advertised endpoint is unreachable, so the real Agent must never have been dialed", measureBandwidthCalls)
	}
}

// loadRegistrarFromPrivateKey writes privateKey to a temp PKCS8 PEM file
// and loads it through the real production loader, matching
// testValidatorClientCert's reasoning in challenge_test.go.
func loadRegistrarFromPrivateKey(t *testing.T, rpc *blockchainbridge.RPCClient, privateKey ed25519.PrivateKey) *blockchainbridge.Registrar {
	t.Helper()
	pkcs8, err := marshalPKCS8(privateKey)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	keyFile := filepath.Join(t.TempDir(), "validator-key.pem")
	if err := os.WriteFile(keyFile, pkcs8, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	registrar, err := blockchainbridge.NewRegistrarFromPKCS8File(rpc, keyFile)
	if err != nil {
		t.Fatalf("load registrar: %v", err)
	}
	return registrar
}

// The daemon must submit nothing at all for a dimension it could not
// score, and must keep retrying it rather than marking it done.
//
// This is the loop-level half of the hardening: MeasureBandwidth
// returning Unscored is only useful if challengeAndSubmit actually
// declines to submit it. Before this, a provider that never heartbeated
// its ResourceCapability.Bandwidth had a full-marks Network score written
// to chain every round, on the strength of a tolerance check that had
// nothing to compare against.
func TestRunSubmitsNothingForAnUnscorableNetworkDimension(t *testing.T) {
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	// No declared capacity: exactly the state a provider is in before its
	// first capability-bearing heartbeat reaches the dashboard.
	fake := &fakeAgentServer{privateKey: agentPriv}
	chain, cancel, done := startValidatorLoop(t, fake)
	defer cancel()

	// Wait until the four scorable dimensions have all been submitted,
	// then keep the loop running long enough that a Network submission
	// would have had several further ticks to appear.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && countEvidenceCalls(chain) < len(Dimensions)-1 {
		time.Sleep(10 * time.Millisecond)
	}
	// The Network probe is retried on a later tick (UnscoredRetryInterval is 10 ms
	// here). Wait for that retry itself, with a deadline, rather than for a fixed
	// window: a loaded runner can close a fixed window before the next tick runs.
	retryDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(retryDeadline) {
		fake.mu.Lock()
		probes := fake.measureBandwidthCalls
		fake.mu.Unlock()
		if probes > DefaultBandwidthProbesPerRound {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	if got := countEvidenceCalls(chain); got != len(Dimensions)-1 {
		t.Errorf("submit_evidence called %d times, want %d -- every dimension except Network, which could not be scored", got, len(Dimensions)-1)
	}

	fake.mu.Lock()
	measureBandwidthCalls := fake.measureBandwidthCalls
	solveChallengeTypes := append([]agentv1.SolveChallengeRequest_Type{}, fake.solveChallengeTypes...)
	fake.mu.Unlock()

	// The probe still runs -- the measurement is fine, it is the
	// *judgement* that cannot be made -- and, because the dimension is
	// never marked done, it is retried on later ticks rather than
	// abandoned. More than one round's worth of probes proves the retry.
	if measureBandwidthCalls <= DefaultBandwidthProbesPerRound {
		t.Errorf("MeasureBandwidth called %d times, want more than one round's %d: an unscored dimension must be retried, not marked done",
			measureBandwidthCalls, DefaultBandwidthProbesPerRound)
	}
	// The other four dimensions must be untouched by this: they are
	// scored and submitted exactly once each, as always.
	counts := map[agentv1.SolveChallengeRequest_Type]int{}
	for _, solveChallengeType := range solveChallengeTypes {
		counts[solveChallengeType]++
	}
	for _, solveChallengeType := range []agentv1.SolveChallengeRequest_Type{
		agentv1.SolveChallengeRequest_TYPE_COMPUTE,
		agentv1.SolveChallengeRequest_TYPE_STORAGE,
		agentv1.SolveChallengeRequest_TYPE_AVAILABILITY,
		agentv1.SolveChallengeRequest_TYPE_RELIABILITY,
	} {
		if counts[solveChallengeType] != 1 {
			t.Errorf("SolveChallenge(%s) called %d times, want 1", solveChallengeType, counts[solveChallengeType])
		}
	}
}

// An unscored Network dimension must still be retried eventually (proven
// above), but not on every single poll tick: that reruns a full
// multi-probe MeasureBandwidth round (real mTLS traffic, several MiB each
// way) against a signal -- the provider's declared capacity -- that only
// changes with the provider's next heartbeat, far slower than the poll
// cadence. This pins the bound: within one UnscoredRetryInterval window,
// at most one round of probes runs no matter how many poll ticks land
// inside it; once the window elapses, a further round runs.
func TestChallengeAndSubmitBacksOffRetryingAnUnscoredNetworkDimension(t *testing.T) {
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	// No declared capacity: exactly TestRunSubmitsNothingForAnUnscorable-
	// NetworkDimension's setup, but with a backoff window wide enough to
	// observe directly instead of the default fast-test value.
	fake := &fakeAgentServer{privateKey: agentPriv}
	const backoff = 300 * time.Millisecond
	_, cancel, done := startValidatorLoop(t, fake, func(cfg *LoopConfig) {
		cfg.UnscoredRetryInterval = backoff
	})
	defer cancel()

	// Several poll ticks (30ms cadence) land inside this window; only the
	// first should have actually run a probe round.
	time.Sleep(backoff - 60*time.Millisecond)
	fake.mu.Lock()
	withinWindow := fake.measureBandwidthCalls
	fake.mu.Unlock()
	if withinWindow > DefaultBandwidthProbesPerRound {
		t.Errorf("measureBandwidthCalls = %d within one UnscoredRetryInterval window, want at most %d (one round)",
			withinWindow, DefaultBandwidthProbesPerRound)
	}

	// Now past the window: a further round must have been attempted.
	time.Sleep(2 * backoff)
	cancel()
	<-done

	fake.mu.Lock()
	afterWindow := fake.measureBandwidthCalls
	fake.mu.Unlock()
	if afterWindow <= withinWindow {
		t.Errorf("measureBandwidthCalls = %d after the backoff window elapsed, want more than %d: a retry should have happened",
			afterWindow, withinWindow)
	}
}

// leaveActiveSet takes this validator out of the active set, keeping it among
// the candidates of the round in flight: the state after request_exit.
func (f *fakeChain) leaveActiveSet() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.roundSetSCALE == nil {
		f.roundSetSCALE = f.activeSetSCALE
	}
	f.activeSetSCALE = scaleEncodeAccountIdVec(nil)
}

func TestRunChallengesNobodyOnceTheValidatorHasLeftTheActiveSet(t *testing.T) {
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	fake := &fakeAgentServer{privateKey: agentPriv, declaredIngressMbps: 1, declaredEgressMbps: 1}
	chain, cancel, done := startValidatorLoop(t, fake, func(cfg *LoopConfig) {
		cfg.PollInterval = 200 * time.Millisecond
	})
	defer cancel()
	// Before the first tick.
	chain.leaveActiveSet()

	time.Sleep(700 * time.Millisecond)
	cancel()
	<-done

	fake.mu.Lock()
	challenges := len(fake.solveChallengeTypes) + fake.measureBandwidthCalls
	fake.mu.Unlock()
	if challenges != 0 || countEvidenceCalls(chain) != 0 {
		t.Errorf("%d challenges and %d submissions from a validator that has left", challenges, countEvidenceCalls(chain))
	}
}

// The exit can take effect while a challenge runs, and the Agent refuses it:
// that failure must not reach the chain as the provider's score.
func TestRunSubmitsNothingWhenTheValidatorLeavesDuringAChallenge(t *testing.T) {
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	var chain atomic.Pointer[fakeChain]
	fake := &fakeAgentServer{privateKey: agentPriv, tamperSignature: true}
	fake.onSolveChallenge = func() {
		for chain.Load() == nil {
			time.Sleep(time.Millisecond)
		}
		chain.Load().leaveActiveSet()
	}
	started, cancel, done := startValidatorLoop(t, fake)
	defer cancel()
	chain.Store(started)

	time.Sleep(500 * time.Millisecond)
	cancel()
	<-done

	fake.mu.Lock()
	challenges := len(fake.solveChallengeTypes)
	fake.mu.Unlock()
	if challenges == 0 {
		t.Fatal("no challenge ran")
	}
	if got := countEvidenceCalls(started); got != 0 {
		t.Errorf("%d submissions after leaving the active set, want 0", got)
	}
}

// Every validator scores a live provider with no signed record as failed. Each
// one's payload_hash is its own, so its evidence can be told apart from the
// others'.
func TestValidatorsScoringAProviderWithNoRecordSendDistinctEvidence(t *testing.T) {
	seen := map[[32]byte]bool{}
	for range 3 {
		_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		chain := &fakeChain{blockNumber: 4200}
		chainServer := httptest.NewServer(http.HandlerFunc(chain.handler))
		defer chainServer.Close()
		rpc, err := blockchainbridge.NewRPCClient(chainServer.URL, &http.Client{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		registrar := loadRegistrarFromPrivateKey(t, rpc, agentPriv)
		self := registrar.Account()
		chain.activeSetSCALE = scaleEncodeAccountIdVec([][32]byte{self})

		provider := accountOf(rrKey(31))
		var gets, dashboardHits atomic.Int32
		box := fakeMailbox(t, accountOf(rrKey(32)), nil, &gets) // answers 404 for provider
		dash := dashboardFor(t, provider, "198.51.100.9:7443", &dashboardHits)
		client := clientFor(t, dash.URL, readerAt(t, rrNow, box.URL))
		client.config.NoDashboardFallback = true

		var logs bytes.Buffer
		cfg := LoopConfig{Chain: rpc, Registrar: registrar, Challenger: client, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
		cfg.applyDefaults()
		ls := newLiveState()
		ls.update(map[[32]byte]uint8{provider: 2}, nil, time.Now().Add(-2*RecentLiveWindow))
		key := roundKey{provider: provider, round: 42, dimension: blockchainbridge.DimensionCompute}
		challengeAndSubmit(context.Background(), cfg, self, key, ls, map[roundKey]bool{}, map[roundKey]*pendingClose{}, map[roundKey]time.Time{})

		if got := countEvidenceCalls(chain); got != 1 {
			t.Fatalf("submit_evidence calls = %d, want 1", got)
		}
		call := chain.calls()[0]
		hash := [32]byte(call[len(call)-32:]) // payload_hash is the last argument
		if hash == [32]byte{} {
			t.Error("the evidence carries an empty payload_hash")
		}
		if seen[hash] {
			t.Error("two validators sent the same payload_hash: the chain keeps only the first")
		}
		seen[hash] = true

		// RR12: the log alone gives back the hash on chain, and says what the mailbox answered.
		var line struct{ Reason, Nonce, PayloadHash string }
		for _, raw := range bytes.Split(logs.Bytes(), []byte("\n")) {
			var fields map[string]any
			if json.Unmarshal(raw, &fields) == nil && fields["nonce"] != nil {
				line.Reason, _ = fields["reason"].(string)
				line.Nonce, _ = fields["nonce"].(string)
				line.PayloadHash, _ = fields["payload_hash"].(string)
			}
		}
		if want := box.URL + ": 404"; !strings.Contains(line.Reason, want) {
			t.Errorf("the logged reason %q does not say %q", line.Reason, want)
		}
		nonce, err := hex.DecodeString(line.Nonce)
		if err != nil || len(nonce) != 32 {
			t.Fatalf("logged nonce %q", line.Nonce)
		}
		if got := unattemptedEvidenceHashWith([32]byte(nonce), self, key, line.Reason); got != hash || line.PayloadHash != hex.EncodeToString(hash[:]) {
			t.Errorf("the log does not reproduce the submitted hash %x", hash)
		}
	}
}
