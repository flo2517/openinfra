package blockchainbridge

import (
	"context"
	"testing"
)

// The record of an execution is found by the proposal's own id, in either half of the archive.
func TestAnEndedProposalIsFoundByItsIDInEitherHalf(t *testing.T) {
	registrar := &Registrar{rpc: governanceNode(t, nil)}
	for id, want := range map[uint32]struct {
		outcome   GovernanceOutcome
		approved  bool
		callError string
	}{
		0: {GovernanceExecuted, true, ""},
		2: {GovernanceFailed, true, "Governance.AlreadyAdmitted"},
		5: {GovernanceExpired, true, ""},
		7: {GovernanceOutdated, false, ""},
	} {
		got, found, err := registrar.endedProposalAt(context.Background(), id, "0xfeed")
		if err != nil || !found {
			t.Fatalf("proposal %d: found %v, err %v", id, found, err)
		}
		if got.ID != id || got.Outcome != want.outcome || got.Approved != want.approved || got.Error != want.callError {
			t.Errorf("proposal %d: got %+v, want %+v", id, got, want)
		}
	}
	if _, found, err := registrar.endedProposalAt(context.Background(), 99, "0xfeed"); err != nil || found {
		t.Fatalf("a proposal with no record: found %v, err %v", found, err)
	}
}

// A runtime older than the archive has no record: the lookup says so, and is no error.
func TestAnOlderRuntimeHasNoEndedRecord(t *testing.T) {
	governanceFixtureSpec = GovernanceHistorySpec - 1
	defer func() { governanceFixtureSpec = supportedSpecVersion }()
	registrar := &Registrar{rpc: governanceNode(t, nil)}
	if _, found, err := registrar.endedProposalAt(context.Background(), 0, "0xfeed"); err != nil || found {
		t.Fatalf("older runtime: found %v, err %v", found, err)
	}
}
