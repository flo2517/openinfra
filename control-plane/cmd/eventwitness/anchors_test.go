package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/eventlog"
)

type fakeAnchors struct {
	found bool
	err   error
}

func (f fakeAnchors) LeaseExistsAtBlock(uint64, [32]byte) (bool, error) {
	return f.found, f.err
}

func anchoredEntry() eventlog.Entry {
	return eventlog.Entry{EventType: "RUNNING", ChainAnchor: &eventlog.ChainAnchor{LeaseID: 7, BlockHash: [32]byte{1}}}
}

func TestAnchorsMatchingFinalizedStateVerify(t *testing.T) {
	if err := verifyChainAnchors([]eventlog.Entry{anchoredEntry()}, fakeAnchors{found: true}); err != nil {
		t.Fatalf("a finalized lease at the anchor's block must verify: %v", err)
	}
}

func TestAnchorNotConfirmedByTheChainIsRejected(t *testing.T) {
	err := verifyChainAnchors([]eventlog.Entry{anchoredEntry()}, fakeAnchors{found: false})
	if err == nil || !strings.Contains(err.Error(), "NOT VERIFIED") {
		t.Fatalf("an anchor the chain does not confirm must be rejected as NOT VERIFIED, got %v", err)
	}
}

func TestChainErrorIsNotAMatch(t *testing.T) {
	err := verifyChainAnchors([]eventlog.Entry{anchoredEntry()}, fakeAnchors{found: true, err: errors.New("simulated chain error")})
	if err == nil {
		t.Fatal("a chain error must never be reported as a match")
	}
}

func TestUnreachableChainIsNotVerified(t *testing.T) {
	checker, err := anchorChecker([]eventlog.Entry{anchoredEntry()}, "http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("building the checker: %v", err)
	}
	if err := verifyChainAnchors([]eventlog.Entry{anchoredEntry()}, checker); err == nil {
		t.Fatal("an unreachable chain must be reported as NOT VERIFIED, never as a match")
	}
}

func TestAnchorsWithoutAnEndpointFailClosed(t *testing.T) {
	_, err := anchorChecker([]eventlog.Entry{anchoredEntry()}, "")
	if err == nil || !strings.Contains(err.Error(), chainRPCEnv) {
		t.Fatalf("anchors with no chain endpoint must fail and name %s, got %v", chainRPCEnv, err)
	}
}

func TestNoAnchorsNeedNoEndpoint(t *testing.T) {
	checker, err := anchorChecker([]eventlog.Entry{{EventType: "CREATED"}}, "")
	if err != nil || checker != nil {
		t.Fatalf("a history with no anchors needs no endpoint: checker=%v err=%v", checker, err)
	}
	if err := verifyChainAnchors([]eventlog.Entry{{EventType: "CREATED"}}, checker); err != nil {
		t.Fatalf("no anchors, nothing to verify: %v", err)
	}
}
