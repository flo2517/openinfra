package providerjoin

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/google/uuid"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// stateRepository answers JoinRecord with a fixed stored row, so BeginJoin's stored-state checks can be driven directly.
type stateRepository struct {
	*memoryRepository
	record JoinRecord
}

func (r *stateRepository) JoinRecord(_ context.Context, _ string) (JoinRecord, error) {
	return r.record, nil
}

func beginWith(t *testing.T, record JoinRecord, mutate func(*controlplanev1.BeginJoinRequest)) error {
	t.Helper()
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(&stateRepository{memoryRepository: newMemoryRepository(), record: record}, newMemoryHeartbeatStore(), &memoryRegistrar{})
	request := &controlplanev1.BeginJoinRequest{
		RequestId: uuid.NewString(), PublicKey: public, Account: public, JoinVersion: 2,
		ProtocolVersion: "1", AgentVersion: "0.1.0",
	}
	mutate(request)
	_, err = service.BeginJoin(context.Background(), request)
	return err
}

func TestBeginJoinRefusesJoinVersionOne(t *testing.T) {
	err := beginWith(t, JoinRecord{}, func(r *controlplanev1.BeginJoinRequest) { r.JoinVersion = 1 })
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("join version 1: code = %s (%v), want InvalidArgument", status.Code(err), err)
	}
}

func TestBeginJoinRefusesAnAccountOfTheWrongLength(t *testing.T) {
	err := beginWith(t, JoinRecord{}, func(r *controlplanev1.BeginJoinRequest) { r.Account = r.Account[:31] })
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("31-byte account: code = %s (%v), want InvalidArgument", status.Code(err), err)
	}
}

func TestBeginJoinAcceptsAnAccountNeverStored(t *testing.T) {
	if err := beginWith(t, JoinRecord{}, func(*controlplanev1.BeginJoinRequest) {}); err != nil {
		t.Fatalf("new account: %v", err)
	}
}

func TestBeginJoinRefusesAPendingAccountWithoutAComposite(t *testing.T) {
	record := JoinRecord{Found: true, Pending: true, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
	if err := beginWith(t, record, func(*controlplanev1.BeginJoinRequest) {}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("pending without composite: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
}

func TestBeginJoinRefusesAnOlderCounterThanTheStoredOne(t *testing.T) {
	record := JoinRecord{Found: true, Rotations: 2, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
	err := beginWith(t, record, func(r *controlplanev1.BeginJoinRequest) { r.Rotations = 1 })
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("counter 1 below stored 2: code = %s (%v), want FailedPrecondition", status.Code(err), err)
	}
	if err := beginWith(t, record, func(r *controlplanev1.BeginJoinRequest) { r.Rotations = 2 }); err != nil {
		t.Fatalf("counter equal to stored: %v", err)
	}
}

func TestBeginJoinRefusesARevokedProvider(t *testing.T) {
	record := JoinRecord{Found: true, Status: sharedv1.NodeStatus_NODE_STATUS_REVOKED}
	if err := beginWith(t, record, func(*controlplanev1.BeginJoinRequest) {}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked: code = %s (%v), want PermissionDenied", status.Code(err), err)
	}
}
