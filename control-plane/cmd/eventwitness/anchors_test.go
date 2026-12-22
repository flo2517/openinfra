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

func anchored(seq uint64, eventType string, subject eventlog.SubjectType) eventlog.Entry {
	return eventlog.Entry{Sequence: seq, EventType: eventType, SubjectType: subject,
		ChainAnchor: &eventlog.ChainAnchor{LeaseID: 7, BlockHash: [32]byte{1}}}
}

func unanchored(seq uint64, eventType string, subject eventlog.SubjectType) eventlog.Entry {
	return eventlog.Entry{Sequence: seq, EventType: eventType, SubjectType: subject}
}

func TestAnchorsMatchingFinalizedStateVerify(t *testing.T) {
	verdict, err := verifyChainAnchors([]eventlog.Entry{anchored(1, "RUNNING", eventlog.SubjectWorkloadLifecycle)}, fakeAnchors{found: true})
	if err != nil || !strings.Contains(verdict, "verified against finalized chain state") {
		t.Fatalf("a finalized lease at the anchor's block must verify: verdict=%q err=%v", verdict, err)
	}
}

func TestAnchorNotConfirmedByTheChainIsRejected(t *testing.T) {
	_, err := verifyChainAnchors([]eventlog.Entry{anchored(1, "RUNNING", eventlog.SubjectWorkloadLifecycle)}, fakeAnchors{found: false})
	if err == nil || !strings.Contains(err.Error(), "NOT VERIFIED") {
		t.Fatalf("an anchor the chain does not confirm must be NOT VERIFIED, got %v", err)
	}
}

func TestChainErrorIsNotAMatch(t *testing.T) {
	_, err := verifyChainAnchors([]eventlog.Entry{anchored(1, "RUNNING", eventlog.SubjectWorkloadLifecycle)}, fakeAnchors{err: errors.New("simulated chain error")})
	if err == nil {
		t.Fatal("a chain error must never be reported as a match")
	}
}

func TestUnreachableChainIsNotVerified(t *testing.T) {
	entries := []eventlog.Entry{anchored(1, "RUNNING", eventlog.SubjectWorkloadLifecycle)}
	checker, err := anchorChecker(entries, "http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("building the checker: %v", err)
	}
	if _, err := verifyChainAnchors(entries, checker); err == nil {
		t.Fatal("an unreachable chain must be NOT VERIFIED, never a match")
	}
}

func TestAnchorsWithoutAnEndpointFailClosed(t *testing.T) {
	_, err := anchorChecker([]eventlog.Entry{anchored(1, "RUNNING", eventlog.SubjectWorkloadLifecycle)}, "")
	if err == nil || !strings.Contains(err.Error(), chainRPCEnv) {
		t.Fatalf("anchors with no endpoint must fail and name %s, got %v", chainRPCEnv, err)
	}
}

// A history with no anchors is a third result, reported in words, not silence.
func TestNoAnchorsIsReportedAsNotConfirmed(t *testing.T) {
	entries := []eventlog.Entry{unanchored(1, "SCHEDULING", eventlog.SubjectWorkloadLifecycle)}
	checker, err := anchorChecker(entries, "")
	if err != nil || checker != nil {
		t.Fatalf("a history with no anchors needs no endpoint: checker=%v err=%v", checker, err)
	}
	verdict, err := verifyChainAnchors(entries, checker)
	if err != nil {
		t.Fatalf("no anchors before the lease is not a rejection: %v", err)
	}
	if verdict != "eventwitness: no chain anchor: not confirmed by the chain" {
		t.Fatalf("verdict = %q, want the explicit not-confirmed line", verdict)
	}
}

// Once a lease exists, a lifecycle event without an anchor is NOT VERIFIED.
func TestLifecycleEventAfterLeasePendingMustCarryAnAnchor(t *testing.T) {
	entries := []eventlog.Entry{
		unanchored(1, "SCHEDULING", eventlog.SubjectWorkloadLifecycle),
		unanchored(2, "LEASE_PENDING", eventlog.SubjectWorkloadLifecycle),
	}
	if _, err := verifyChainAnchors(entries, nil); err == nil || !strings.Contains(err.Error(), "NOT VERIFIED") {
		t.Fatalf("a lifecycle event from LEASE_PENDING on with no anchor must be NOT VERIFIED, got %v", err)
	}
}

// Anchors removed from a history that has them must not pass silently.
func TestAnchorsRemovedFromAHistoryAreNotVerified(t *testing.T) {
	entries := []eventlog.Entry{
		anchored(1, "SCHEDULING", eventlog.SubjectWorkloadLifecycle),
		unanchored(2, "LEASE_PENDING", eventlog.SubjectWorkloadLifecycle),
	}
	checker, err := anchorChecker(entries, "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyChainAnchors(entries, checker); err == nil {
		t.Fatal("a required anchor that is missing must be NOT VERIFIED")
	}
}

func TestProviderAttestedEntryWithoutAnAnchorIsNotVerified(t *testing.T) {
	entries := []eventlog.Entry{unanchored(1, "RUNNING", eventlog.SubjectProviderAttested)}
	if _, err := verifyChainAnchors(entries, nil); err == nil {
		t.Fatal("a PROVIDER_ATTESTED entry must carry an anchor")
	}
}

func TestPreLeaseEventDoesNotNeedAnAnchor(t *testing.T) {
	// Guard: entries with no anchor and no required class are the pre-lease case.
	if missingRequiredAnchors([]eventlog.Entry{unanchored(1, "CREATED", eventlog.SubjectWorkloadLifecycle)}) != 0 {
		t.Fatal("a pre-lease event must not count as missing an anchor")
	}
}
