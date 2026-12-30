package providerjoin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/blockchainbridge"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

// chainedService is a join service whose finalized reads come from chain, with a memory repository.
func chainedService(chain JoinChain) (*Service, *memoryRepository) {
	repository := newMemoryRepository()
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.SetChainGenesis(testChainGenesis)
	service.SetJoinChain(chain)
	service.SetCertificateAuthority(joinFixtureCA())
	return service, repository
}

// beginJoinV2 begins a join of signingKey for account, at counter rotations.
func beginJoinV2(t *testing.T, service *Service, account, signingKey []byte, rotations uint64) *controlplanev1.BeginJoinResponse {
	t.Helper()
	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId: uuid.NewString(), PublicKey: signingKey, Account: account, Rotations: rotations,
		JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	return begin
}

// signJoinV2 is the complete request of a join, signed by private for genesis and the TLS key.
// joinTLSKey is the TLS public key every test join sends and signs over: a join always sends one.
func joinTLSKey() []byte { return bytes.Repeat([]byte{0x6b}, 32) }

func signJoinV2(begin *controlplanev1.BeginJoinResponse, requestID string, private ed25519.PrivateKey, account, signingKey []byte, rotations uint64, genesis [32]byte, tls []byte) *controlplanev1.CompleteJoinRequest {
	if tls == nil {
		tls = joinTLSKey()
	}
	message := JoinMessage(genesis, Challenge{
		Nonce: begin.ChallengeNonce, Account: account, PublicKey: signingKey, Rotations: rotations, JoinVersion: joinVersion,
	}, tls)
	return &controlplanev1.CompleteJoinRequest{
		RequestId:          requestID,
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: ed25519.Sign(private, message),
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
		TlsPublicKey:       tls,
	}
}

// A rotated identity joins with the key in force; the account stays the identity. The chain shows the account's counter
// and the key that belongs to it.
func TestCompleteJoinOfARotatedIdentityUsesTheKeyInForce(t *testing.T) {
	account, _ := newTestKey(t)
	next, nextPrivate := newTestKey(t)
	chain := &fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 9, CurrentKey: next, Rotations: 1, KeyIdentity: account}}
	service, repository := chainedService(chain)

	begin := beginJoinV2(t, service, account, next, 1)
	request := signJoinV2(begin, uuid.NewString(), nextPrivate, account, next, 1, testChainGenesis, nil)
	completed, err := service.CompleteJoin(context.Background(), request)
	if err != nil {
		t.Fatalf("complete join of the key in force: %v", err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(account)); completed.ProviderId != want {
		t.Fatalf("provider id = %s, want sha256 of the account %s", completed.ProviderId, want)
	}
	if len(repository.completion) != 1 {
		t.Fatalf("completions = %d, want 1", len(repository.completion))
	}
}

// Each of these is refused, and nothing is stored (formats §3: the chain's rules at one finalized head).
func TestCompleteJoinRefusesWhatTheChainDoesNotAllow(t *testing.T) {
	account, accountPrivate := newTestKey(t)
	key, keyPrivate := newTestKey(t)
	other, _ := newTestKey(t)
	cases := map[string]struct {
		state      blockchainbridge.JoinChainState
		signingKey []byte
		private    ed25519.PrivateKey
		rotations  uint64
		readErr    error
		code       codes.Code
	}{
		"another key is in force": {
			state:      blockchainbridge.JoinChainState{Block: 9, CurrentKey: other, Rotations: 1},
			signingKey: key, private: keyPrivate, rotations: 1, code: codes.FailedPrecondition,
		},
		"the counter is not the chain's": {
			state:      blockchainbridge.JoinChainState{Block: 9, CurrentKey: key, Rotations: 2, KeyIdentity: account},
			signingKey: key, private: keyPrivate, rotations: 1, code: codes.FailedPrecondition,
		},
		"the key is retired": {
			state:      blockchainbridge.JoinChainState{Block: 9, CurrentKey: key, Rotations: 1, KeyIdentity: account, KeyRetired: true},
			signingKey: key, private: keyPrivate, rotations: 1, code: codes.FailedPrecondition,
		},
		"the key belongs to another identity": {
			state:      blockchainbridge.JoinChainState{Block: 9, CurrentKey: key, Rotations: 1, KeyIdentity: other},
			signingKey: key, private: keyPrivate, rotations: 1, code: codes.FailedPrecondition,
		},
		"the account is the key of another identity": {
			state:      blockchainbridge.JoinChainState{Block: 9, CurrentKey: key, Rotations: 1, KeyIdentity: account, AccountIdentity: other},
			signingKey: key, private: keyPrivate, rotations: 1, code: codes.FailedPrecondition,
		},
		"the account key is retired": {
			state:      blockchainbridge.JoinChainState{Block: 9, CurrentKey: key, Rotations: 1, KeyIdentity: account, AccountRetired: true},
			signingKey: key, private: keyPrivate, rotations: 1, code: codes.FailedPrecondition,
		},
		"the account key of a rotated identity": {
			state:      blockchainbridge.JoinChainState{Block: 9, CurrentKey: key, Rotations: 1, KeyIdentity: account},
			signingKey: account, private: accountPrivate, rotations: 0, code: codes.FailedPrecondition,
		},
		"the chain cannot be read": {
			state:      blockchainbridge.JoinChainState{},
			signingKey: key, private: keyPrivate, rotations: 1, readErr: errors.New("node down"), code: codes.Unavailable,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			service, repository := chainedService(&fixedJoinChain{state: c.state, err: c.readErr})
			begin := beginJoinV2(t, service, account, c.signingKey, c.rotations)
			request := signJoinV2(begin, uuid.NewString(), c.private, account, c.signingKey, c.rotations, testChainGenesis, nil)
			response, err := service.CompleteJoin(context.Background(), request)
			if status.Code(err) != c.code || response != nil {
				t.Fatalf("code = %s (%v), want %s and no response", status.Code(err), err, c.code)
			}
			if len(repository.completion) != 0 {
				t.Fatal("a refused join stored a completion")
			}
		})
	}
}

// A key replaced on the chain after the challenge is issued: the retry of the same request is refused, not answered
// from the stored completion.
func TestARetryAfterTheKeyWasReplacedOnTheChainIsRefused(t *testing.T) {
	account, private := newTestKey(t)
	chain := &fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}}
	service, _ := chainedService(chain)
	begin := beginJoinV2(t, service, account, account, 0)
	requestID := uuid.NewString()
	request := signJoinV2(begin, requestID, private, account, account, 0, testChainGenesis, nil)
	if _, err := service.CompleteJoin(context.Background(), request); err != nil {
		t.Fatalf("first join: %v", err)
	}
	other, _ := newTestKey(t)
	chain.state = blockchainbridge.JoinChainState{Block: 9, CurrentKey: other, Rotations: 1, KeyIdentity: account}
	response, err := service.CompleteJoin(context.Background(), request)
	if status.Code(err) != codes.FailedPrecondition || response != nil {
		t.Fatalf("retry after the replacement: code = %s (%v), want FailedPrecondition and no response", status.Code(err), err)
	}
}

// The join is signed for one chain: the same signature, made for another genesis, is refused.
func TestCompleteJoinIsSignedForTheChainGenesis(t *testing.T) {
	account, private := newTestKey(t)
	service, _ := chainedService(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	begin := beginJoinV2(t, service, account, account, 0)
	other := testChainGenesis
	other[0] ^= 0xff
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, other, nil)
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("another genesis: code = %s (%v), want Unauthenticated", status.Code(err), err)
	}
}

// The TLS key is signed: a signature made for one key does not carry to another.
func TestCompleteJoinSignsTheTLSKey(t *testing.T) {
	account, private := newTestKey(t)
	service, _ := chainedService(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	begin := beginJoinV2(t, service, account, account, 0)
	signedFor, _ := newTestKey(t)
	other, _ := newTestKey(t)
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, testChainGenesis, signedFor)
	request.TlsPublicKey = other
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("another TLS key: code = %s (%v), want Unauthenticated", status.Code(err), err)
	}
}

// A TLS key that is neither 32 bytes nor absent is refused before anything else.
func TestCompleteJoinRefusesATLSKeyOfTheWrongLength(t *testing.T) {
	account, private := newTestKey(t)
	service, _ := chainedService(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	begin := beginJoinV2(t, service, account, account, 0)
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, testChainGenesis, nil)
	request.TlsPublicKey = make([]byte, 33)
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("33-byte TLS key: code = %s (%v), want InvalidArgument", status.Code(err), err)
	}
}

// A service without a chain genesis or a chain reader accepts no join at all.
func TestCompleteJoinIsRefusedWithoutAChain(t *testing.T) {
	account, private := newTestKey(t)
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	begin := beginJoinV2(t, service, account, account, 0)
	request := signJoinV2(begin, uuid.NewString(), private, account, account, 0, testChainGenesis, nil)
	if _, err := service.CompleteJoin(context.Background(), request); status.Code(err) != codes.Unavailable {
		t.Fatalf("no chain: code = %s (%v), want Unavailable", status.Code(err), err)
	}
}

// BeginJoin tells the Agent the genesis its join is signed for, so an Agent that reads no chain can sign (formats §3).
func TestBeginJoinTellsTheAgentTheChainGenesis(t *testing.T) {
	account, _ := newTestKey(t)
	service, _ := chainedService(&fixedJoinChain{state: blockchainbridge.JoinChainState{Block: 7}})
	begin := beginJoinV2(t, service, account, account, 0)
	if string(begin.ChainGenesis) != string(testChainGenesis[:]) {
		t.Fatalf("chain genesis = %x, want the service's genesis", begin.ChainGenesis)
	}
}
