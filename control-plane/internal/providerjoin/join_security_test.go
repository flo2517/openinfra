package providerjoin

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/openinfra/network/internal/blockchainbridge"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A provider that is not ACTIVE in the store is registered under its account, the identity the chain knows it by.
func TestCompleteJoinRegistersTheAccountOfARotatedIdentity(t *testing.T) {
	account, _ := newTestKey(t)
	next, nextPrivate := newTestKey(t)
	chain := &fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 9, CurrentKey: next, Rotations: 1, KeyIdentity: account}}
	registrar := &memoryRegistrar{}
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), registrar)
	service.SetJoinChain(chain)

	begin := beginJoinV2(t, service, account, next, 1)
	request := signJoinV2(begin, uuid.NewString(), nextPrivate, account, next, 1, testChainGenesis, nil)
	if _, err := service.CompleteJoin(context.Background(), request); err != nil {
		t.Fatalf("complete join: %v", err)
	}
	if len(registrar.identities) != 1 {
		t.Fatalf("registrations = %d, want 1", len(registrar.identities))
	}
	var want [32]byte
	copy(want[:], account)
	if registrar.identities[0] != want {
		t.Fatalf("registered identity = %x, want the account %x, not the key in force", registrar.identities[0], want)
	}
}

// 32 zero bytes sign the same message as "no TLS key", so they are refused as a TLS key.
func TestCompleteJoinRefusesAnAllZeroTLSKey(t *testing.T) {
	account, private := newTestKey(t)
	service, _ := chainedService(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	begin := beginJoinV2(t, service, account, account, 0)
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, testChainGenesis, nil)
	request.TlsPublicKey = make([]byte, 32)
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("all-zero TLS key: code = %s (%v), want InvalidArgument", status.Code(err), err)
	}
}

// A definite refusal by the chain's rules uses the challenge up, so the same challenge cannot be tried again.
func TestARefusedChallengeCannotBeTriedAgain(t *testing.T) {
	account, private := newTestKey(t)
	next, _ := newTestKey(t)
	chain := &fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7, CurrentKey: next}}
	service, repository := chainedService(chain)
	begin := beginJoinV2(t, service, account, account, 0)
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, testChainGenesis, nil)
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("refused join: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
	chain.state = blockchainbridge.JoinChainState{Block: 8}
	if _, err := service.CompleteJoin(context.Background(), request); err == nil {
		t.Fatal("the refused challenge was accepted on a second try")
	}
	if len(repository.completion) != 0 {
		t.Fatalf("completions = %d, want none", len(repository.completion))
	}
}

// A challenge causes a bounded number of chain reads; after them it is refused without a read.
func TestAChallengeCausesAFewChainReadsOnly(t *testing.T) {
	account, private := newTestKey(t)
	chain := &fixedJoinChain{err: errors.New("chain unreachable")}
	service, _ := chainedService(chain)
	begin := beginJoinV2(t, service, account, account, 0)
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, testChainGenesis, nil)
	for attempt := 1; attempt <= maxChainReadsPerChallenge; attempt++ {
		if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.Unavailable {
			t.Fatalf("attempt %d: code = %s (%v), want Unavailable from the chain read", attempt, status.Code(err), err)
		}
	}
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("attempt after the limit: code = %s (%v), want ResourceExhausted", status.Code(err), err)
	}
}

// An old Agent hears that it must update, as a refusal of its version, before any other field is checked.
func TestBeginJoinRefusesAnOldAgentAsAVersionRefusal(t *testing.T) {
	account, _ := newTestKey(t)
	service, _ := chainedService(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	request := &controlplanev1.BeginJoinRequest{RequestId: uuid.NewString(), PublicKey: account, JoinVersion: 1}
	_, err := service.BeginJoin(context.Background(), request)
	if status.Code(err) != codes.FailedPrecondition || err == nil {
		t.Fatalf("join version 1: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
	if want := "update the Agent to join version 2"; status.Convert(err).Message() != want {
		t.Fatalf("message = %q, want %q", status.Convert(err).Message(), want)
	}
}

// The chain counts rotations as u32, so a larger counter is refused.
func TestValidateBeginJoinRefusesRotationsAboveU32(t *testing.T) {
	account, _ := newTestKey(t)
	request := &controlplanev1.BeginJoinRequest{
		RequestId: uuid.NewString(), PublicKey: account, Account: account,
		JoinVersion: joinVersion, Rotations: 1 << 32,
	}
	if err := validateBeginJoin(request, false); err == nil {
		t.Fatal("a counter above 2^32-1 was accepted")
	}
}

// A serialization conflict is retryable, a unique violation is a clear refusal, neither is Internal.
func TestPostgresConflictsAreNotInternal(t *testing.T) {
	if got := status.Code(repositoryError(&pgconn.PgError{Code: "40001"})); got != codes.Unavailable {
		t.Fatalf("serialization failure: code = %s, want Unavailable", got)
	}
	if got := status.Code(repositoryError(&pgconn.PgError{Code: "23505"})); got != codes.FailedPrecondition {
		t.Fatalf("unique violation: code = %s, want FailedPrecondition", got)
	}
}

// A head older than a key read already stored for any provider is stale, and is refused before the rules.
func TestCompleteJoinRefusesAHeadOlderThanAStoredKeyRead(t *testing.T) {
	account, private := newTestKey(t)
	service, repository := chainedService(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	repository.highestBlock = 10
	begin := beginJoinV2(t, service, account, account, 0)
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, testChainGenesis, nil)
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.Unavailable {
		t.Fatalf("stale head: code = %s (%v), want Unavailable", status.Code(err), err)
	}
}
