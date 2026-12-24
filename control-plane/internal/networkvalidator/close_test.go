package networkvalidator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/OneOfOne/xxhash"
	"github.com/openinfra/network/internal/blockchainbridge"
)

// storagePrefix is twox128(pallet) ++ twox128(item), the head of a storage
// key.
func storagePrefix(pallet, item string) []byte {
	var prefix []byte
	for _, name := range []string{pallet, item} {
		for seed := uint64(0); seed < 2; seed++ {
			prefix = binary.LittleEndian.AppendUint64(prefix, xxhash.Checksum64S([]byte(name), seed))
		}
	}
	return prefix
}

// scaleEncodeSubmissions builds a BoundedVec<Submission, _>: only the
// validator of each entry matters to the close path.
func scaleEncodeSubmissions(validators [][32]byte) []byte {
	out := []byte{byte(len(validators) << 2)}
	for _, validator := range validators {
		out = append(out, validator[:]...)
		out = append(out, make([]byte, 2+4+32)...)
	}
	return out
}

type closeValidator struct {
	account [32]byte
	cfg     LoopConfig
	pending map[roundKey]*pendingClose
}

// newCloseFixture starts a fake chain and count validators that each
// evidenced the same (provider, round 42, compute).
func newCloseFixture(t *testing.T, count int) (*fakeChain, roundKey, []closeValidator) {
	t.Helper()
	chain := &fakeChain{closeLands: true}
	server := httptest.NewServer(http.HandlerFunc(chain.handler))
	t.Cleanup(server.Close)
	rpc, err := blockchainbridge.NewRPCClient(server.URL, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("new RPC client: %v", err)
	}
	key := roundKey{provider: fill32(0xAA), round: 42, dimension: blockchainbridge.DimensionCompute}
	validators := make([]closeValidator, count)
	for i := range validators {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate validator key: %v", err)
		}
		registrar := loadRegistrarFromPrivateKey(t, rpc, private)
		cfg := LoopConfig{
			Chain:             rpc,
			Registrar:         registrar,
			RoundLength:       RoundLength(100),
			CloseAttemptDelay: time.Nanosecond,
			Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		cfg.applyDefaults()
		validators[i] = closeValidator{
			account: registrar.Account(),
			cfg:     cfg,
			pending: map[roundKey]*pendingClose{key: {evidencedAt: time.Now().Add(-time.Minute)}},
		}
		chain.evidenceBy = append(chain.evidenceBy, registrar.Account())
	}
	for _, validator := range validators {
		validator.pending[key].committee = slices.Clone(chain.evidenceBy)
	}
	return chain, key, validators
}

func (v closeValidator) attempt(block uint64) {
	attemptPendingCloses(context.Background(), v.cfg, v.account, v.pending, block)
}

func TestSubmittersTakeTurnsSoARoundIsClosedByOneCall(t *testing.T) {
	chain, _, validators := newCloseFixture(t, 3)

	// Round 42 is blocks 4200..4299; walk every block of the next round.
	for block := uint64(4300); block < 4400; block++ {
		for _, validator := range validators {
			validator.attempt(block)
		}
	}

	if got := countCloseCalls(chain); got != 1 {
		t.Errorf("close_round called %d times for one round, want 1", got)
	}
	for i, validator := range validators {
		if len(validator.pending) != 0 {
			t.Errorf("validator %d still has the closed round pending", i)
		}
	}
}

func TestTheNextTurnClosesWhenTheFirstValidatorIsOffline(t *testing.T) {
	chain, key, validators := newCloseFixture(t, 3)
	var online []closeValidator
	for _, validator := range validators {
		if closeTurn(key, validator.account, submissionsOf(chain.evidenceBy)) != 0 {
			online = append(online, validator)
		}
	}
	if len(online) != 2 {
		t.Fatalf("%d validators have a turn after the first, want 2", len(online))
	}

	for _, validator := range online {
		validator.attempt(4300)
		validator.attempt(4300 + DefaultCloseTurnBlocks - 1)
	}
	if got := countCloseCalls(chain); got != 0 {
		t.Fatalf("close_round called %d times during the first turn by validators of later turns, want 0", got)
	}
	for block := uint64(4300) + DefaultCloseTurnBlocks; block < 4400; block++ {
		for _, validator := range online {
			validator.attempt(block)
		}
	}
	if got := countCloseCalls(chain); got != 1 {
		t.Errorf("close_round called %d times, want 1", got)
	}
}

func TestCloseIsNotCalledWhenItWouldOnlyFail(t *testing.T) {
	for _, tc := range []struct {
		name        string
		submitters  int
		closed      bool
		block       uint64
		wantPending bool
	}{
		{name: "the round is still running", submitters: 3, block: 4299, wantPending: true},
		{name: "already closed", submitters: 3, closed: true, block: 4350},
		{name: "below quorum, evidence can still arrive", submitters: 2, block: 4350, wantPending: true},
		{name: "below quorum, evidence can no longer arrive", submitters: 2, block: 4400},
		{name: "the closing window has passed", submitters: 3, block: 4600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, _, validators := newCloseFixture(t, tc.submitters)
			chain.roundClosed = tc.closed

			for _, validator := range validators {
				validator.attempt(tc.block)
			}

			if got := countCloseCalls(chain); got != 0 {
				t.Errorf("close_round called %d times, want 0", got)
			}
			for _, validator := range validators {
				if got := len(validator.pending) == 1; got != tc.wantPending {
					t.Errorf("round still pending = %v, want %v", got, tc.wantPending)
				}
			}
		})
	}
}

func TestCloseFollowsTheChainsQuorum(t *testing.T) {
	chain, _, validators := newCloseFixture(t, 3)
	for _, validator := range validators {
		validator.cfg.MinQuorum = 4
		validator.attempt(4350)
	}
	if got := countCloseCalls(chain); got != 0 {
		t.Errorf("close_round called %d times with 3 submissions and a quorum of 4, want 0", got)
	}
}

// A call that does not close the round (rejected at dispatch, which RPC does
// not show) is retried only after every other submitter's turn, and a bounded
// number of times.
func TestFailingCloseCallsAreSpacedAndBounded(t *testing.T) {
	chain, _, validators := newCloseFixture(t, 3)
	chain.closeLands = false

	calls := 0
	var blocksOfCalls []uint64
	for block := uint64(4300); block < 4600; block++ {
		for _, validator := range validators {
			validator.attempt(block)
		}
		if got := countCloseCalls(chain); got != calls {
			if got != calls+1 {
				t.Fatalf("block %d: %d calls at once", block, got-calls)
			}
			calls = got
			blocksOfCalls = append(blocksOfCalls, block)
		}
	}
	for i := 1; i < len(blocksOfCalls); i++ {
		if gap := blocksOfCalls[i] - blocksOfCalls[i-1]; gap < DefaultCloseTurnBlocks {
			t.Errorf("calls %d blocks apart, want at least %d", gap, DefaultCloseTurnBlocks)
		}
	}
	if limit := len(validators) * DefaultMaxCloseAttempts; calls > limit {
		t.Errorf("close_round called %d times, want at most %d", calls, limit)
	}
}

func TestCloseTurnIsAPermutationThatRotates(t *testing.T) {
	validators := [][32]byte{fill32(1), fill32(2), fill32(3)}
	first := map[[32]byte]bool{}
	for round := uint64(0); round < 60; round++ {
		key := roundKey{provider: fill32(0xAA), round: round, dimension: blockchainbridge.DimensionStorage}
		seen := map[uint64]bool{}
		for _, validator := range validators {
			turn := closeTurn(key, validator, submissionsOf(validators))
			if turn >= 3 || seen[turn] {
				t.Fatalf("round %d: turns are not a permutation of 0..2", round)
			}
			seen[turn] = true
			if turn == 0 {
				first[validator] = true
			}
		}
		if turn := closeTurn(key, fill32(9), submissionsOf(validators)); turn != 3 {
			t.Fatalf("a validator with no submission has turn %d, want 3 (last)", turn)
		}
	}
	if len(first) != len(validators) {
		t.Errorf("only %d of %d validators ever had the first turn", len(first), len(validators))
	}
}

func submissionsOf(validators [][32]byte) []blockchainbridge.Submission {
	submissions := make([]blockchainbridge.Submission, len(validators))
	for i, validator := range validators {
		submissions[i].Validator = validator
	}
	return submissions
}

func TestAnIncompleteRoundClosesOnlyOnceEvidenceHasEnded(t *testing.T) {
	chain, key, validators := newCloseFixture(t, 3)
	for _, validator := range validators {
		validator.pending[key].committee = append(validator.pending[key].committee, fill32(0x0F))
	}

	for block := uint64(4300); block < 4400; block++ {
		for _, validator := range validators {
			validator.attempt(block)
		}
	}
	if got := countCloseCalls(chain); got != 0 {
		t.Fatalf("close_round called %d times while a seat is still awaited, want 0", got)
	}
	for block := uint64(4400); block < 4500; block++ {
		for _, validator := range validators {
			validator.attempt(block)
		}
	}
	if got := countCloseCalls(chain); got != 1 {
		t.Errorf("close_round called %d times, want 1", got)
	}
}

// Calls that do not close the round show each validator's turn: a round that
// waited for a seat is still called by one validator at a time.
func TestARoundThatWaitedIsStillClosedInTurns(t *testing.T) {
	for _, tc := range []struct {
		name string
		// lastSubmission is the block at which the awaited seat submits, 0
		// for never.
		lastSubmission uint64
		firstCall      uint64
	}{
		{name: "the seat stays silent", firstCall: 4400},
		{name: "the seat submits after the round", lastSubmission: 4360, firstCall: 4360},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, key, validators := newCloseFixture(t, 4)
			chain.closeLands = false
			late := validators[3].account
			chain.evidenceBy = chain.evidenceBy[:3]

			var blocksOfCalls []uint64
			for block := uint64(4300); block < 4460; block++ {
				if block == tc.lastSubmission {
					chain.evidenceBy = append(chain.evidenceBy, late)
				}
				before := countCloseCalls(chain)
				for _, validator := range validators[:3] {
					validator.attempt(block)
				}
				switch calls := countCloseCalls(chain) - before; calls {
				case 0:
				case 1:
					blocksOfCalls = append(blocksOfCalls, block)
				default:
					t.Fatalf("block %d: %d calls at once", block, calls)
				}
			}

			turn := uint64(3)
			for _, validator := range validators[:3] {
				turn = min(turn, closeTurn(key, validator.account, submissionsOf(chain.evidenceBy)))
			}
			if want := tc.firstCall + turn*DefaultCloseTurnBlocks; len(blocksOfCalls) == 0 || blocksOfCalls[0] != want {
				t.Errorf("calls at blocks %v, want the first at %d", blocksOfCalls, want)
			}
		})
	}
}
