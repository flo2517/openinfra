package blockchainbridge

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

// listFixture is a fake finalized chain with the given live proposals and the
// next id, read through the real RPC client.
func listFixture(t *testing.T, next uint32, live map[uint32]*govProposal) (*RPCClient, *govTestChain) {
	t.Helper()
	chain := newGovTestChain(t, [][32]byte{govTestProvider(0xC1)})
	chain.nextID = next
	chain.proposals = live
	server := httptest.NewServer(chain.handler())
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return rpc, chain
}

func TestListGovernanceProposalsReturnsLiveProposalsNewestFirst(t *testing.T) {
	voter := govTestProvider(0xB1)
	live := map[uint32]*govProposal{
		1: {proposer: govTestProvider(0xA1), call: EncodeVerifyProviderCall(govTestProvider(0x07)), createdAt: 40,
			votes: []GovernanceVote{{Voter: voter, Approve: true}}},
		3: {proposer: govTestProvider(0xA2), call: EncodeVerifyProviderCall(govTestProvider(0x08)), createdAt: 50,
			approved: true, executableAt: 90, expiresAt: 190},
	}
	rpc, _ := listFixture(t, 5, live)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := ListGovernanceProposals(ctx, rpc, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if list.NextProposalID != 5 || list.ScannedFrom != 0 {
		t.Fatalf("next=%d scanned_from=%d, want next=5 scanned_from=0", list.NextProposalID, list.ScannedFrom)
	}
	// Ids 4, 2 and 0 are closed (executed or expired) and must be absent.
	if len(list.Live) != 2 || list.Live[0].ID != 3 || list.Live[1].ID != 1 {
		t.Fatalf("live = %+v, want ids [3 1] newest first", list.Live)
	}
	if !list.Live[0].Proposal.Approved || list.Live[0].Proposal.ExecutableAt != 90 {
		t.Fatalf("approved proposal wrong: %+v", list.Live[0].Proposal)
	}
	if list.Live[1].Proposal.Approved || countApprovals(list.Live[1].Proposal) != 1 || !list.Live[1].Proposal.HasVoted(voter) {
		t.Fatalf("voting proposal wrong: %+v", list.Live[1].Proposal)
	}
}

func TestListGovernanceProposalsOnlyScansTheWindow(t *testing.T) {
	live := map[uint32]*govProposal{
		0: {proposer: govTestProvider(0xA1), call: EncodeVerifyProviderCall(govTestProvider(0x07)), createdAt: 1},
		4: {proposer: govTestProvider(0xA1), call: EncodeVerifyProviderCall(govTestProvider(0x07)), createdAt: 9},
	}
	rpc, _ := listFixture(t, 5, live)

	list, err := ListGovernanceProposals(context.Background(), rpc, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if list.ScannedFrom != 3 {
		t.Fatalf("scanned_from = %d, want 3 for a window of 2 over 5 ids", list.ScannedFrom)
	}
	// Id 0 is live but outside the window: it must not be listed, and the
	// response says where the scan started so the gap is visible.
	if len(list.Live) != 1 || list.Live[0].ID != 4 {
		t.Fatalf("live = %+v, want only id 4", list.Live)
	}
}

func TestListGovernanceProposalsClampsTheWindow(t *testing.T) {
	rpc, _ := listFixture(t, 3, nil)
	list, err := ListGovernanceProposals(context.Background(), rpc, "", 10_000)
	if err != nil {
		t.Fatal(err)
	}
	if list.ScannedFrom != 0 || len(list.Live) != 0 || list.NextProposalID != 3 {
		t.Fatalf("unexpected list: %+v", list)
	}
}

func TestListGovernanceProposalsEmptyChain(t *testing.T) {
	rpc, _ := listFixture(t, 0, nil)
	list, err := ListGovernanceProposals(context.Background(), rpc, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if list.NextProposalID != 0 || len(list.Live) != 0 {
		t.Fatalf("empty chain listed %+v", list)
	}
}

func TestListGovernanceProposalsHonoursContextDeadline(t *testing.T) {
	rpc, _ := listFixture(t, 3, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ListGovernanceProposals(ctx, rpc, "", 0); err == nil {
		t.Fatal("a cancelled context must fail the list, not return an empty one")
	}
}
