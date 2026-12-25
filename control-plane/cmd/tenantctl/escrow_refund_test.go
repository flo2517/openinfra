package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

var refundPayer = [32]byte{1, 2, 3}

func fundedEscrow(head uint64) blockchainbridge.EscrowRefundState {
	return blockchainbridge.EscrowRefundState{Found: true, State: "Funded", Payer: refundPayer, Head: head, FundedAt: 50}
}

// The lease states the refund must read: running, never started, never started and abandoned, and ended.
func TestRefundRefusesARunningLeaseWhateverSendAnywayIs(t *testing.T) {
	running := refundLeaseView{Found: true, State: 1}
	for _, send := range []bool{false, true} {
		_, err := escrowRefundDecision(fundedEscrow(1_000_000), running, 7, refundPayer, send)
		if err == nil || !strings.Contains(err.Error(), "stop the lease instead") {
			t.Fatalf("running lease (send-anyway %v): %v", send, err)
		}
	}
}

func TestRefundRefusesAnUnstartedLeaseAndNamesTheStopBlock(t *testing.T) {
	unstarted := refundLeaseView{Found: true, State: 0, Unstart: blockchainbridge.UnstartedLeaseState{Found: true, ScheduledAt: 1000}}
	for _, send := range []bool{false, true} {
		_, err := escrowRefundDecision(fundedEscrow(1_000_000), unstarted, 7, refundPayer, send)
		if err == nil || !strings.Contains(err.Error(), "from block 1200") || !strings.Contains(err.Error(), "never started") {
			t.Fatalf("unstarted lease (send-anyway %v): %v", send, err)
		}
	}
}

func TestRefundRefusesAStartedButConfirmedUnstartedRecord(t *testing.T) {
	confirmed := refundLeaseView{Found: true, State: 0, Unstart: blockchainbridge.UnstartedLeaseState{Found: true, Confirmed: true, ScheduledAt: 1000}}
	if _, err := escrowRefundDecision(fundedEscrow(1_000_000), confirmed, 7, refundPayer, true); err == nil {
		t.Fatal("a confirmed lease must be refused")
	}
}

// An abandoned lease (no unstarted record any more) is checked by date from funding.
func TestRefundOfAnAbandonedLeaseWaitsForTheDate(t *testing.T) {
	abandoned := refundLeaseView{Found: true, State: 0}
	if _, err := escrowRefundDecision(fundedEscrow(100), abandoned, 7, refundPayer, false); err == nil || !strings.Contains(err.Error(), "block 28850") {
		t.Fatalf("early after abandon: %v", err)
	}
	if done, err := escrowRefundDecision(fundedEscrow(28850), abandoned, 7, refundPayer, false); done || err != nil {
		t.Fatalf("after the window: done=%v err=%v", done, err)
	}
}

// A lease that ended counts the window from its end block, not from the last payment.
func TestRefundOfAnEndedLeaseCountsFromItsEnd(t *testing.T) {
	ended := refundLeaseView{Found: true, State: 3, End: 40000}
	state := fundedEscrow(40000 + 28800 - 1)
	if _, err := escrowRefundDecision(state, ended, 7, refundPayer, false); err == nil || !strings.Contains(err.Error(), "block 68800") {
		t.Fatalf("ended, one block early: %v", err)
	}
	state.Head = 68800
	if done, err := escrowRefundDecision(state, ended, 7, refundPayer, false); done || err != nil {
		t.Fatalf("ended, at the window: done=%v err=%v", done, err)
	}
}

func TestRefundRefusesAWalletThatIsNotThePayer(t *testing.T) {
	other := [32]byte{9}
	if _, err := escrowRefundDecision(fundedEscrow(1_000_000), refundLeaseView{}, 7, other, false); err == nil || !strings.Contains(err.Error(), "not the payer") {
		t.Fatalf("other payer: %v", err)
	}
}

func TestRefundIsDoneOnceRefundedAndRefusedWithoutAnEscrow(t *testing.T) {
	refunded := blockchainbridge.EscrowRefundState{Found: true, State: "Refunded", Payer: refundPayer}
	if done, err := escrowRefundDecision(refunded, refundLeaseView{}, 7, refundPayer, false); !done || err != nil {
		t.Fatalf("refunded twice: done=%v err=%v", done, err)
	}
	if _, err := escrowRefundDecision(blockchainbridge.EscrowRefundState{}, refundLeaseView{}, 7, refundPayer, false); err == nil {
		t.Fatal("no escrow must be refused")
	}
}

func TestParseEscrowRefundNeedsItsFlags(t *testing.T) {
	var stderr bytes.Buffer
	if _, err := parseEscrowRefund([]string{"--wallet", "w", "--chain", "c"}, &stderr); err == nil {
		t.Fatal("missing --lease-id must be refused")
	}
	req, err := parseEscrowRefund([]string{"--wallet", "w", "--chain", "c", "--lease-id", "7", "--yes", "--wait-secs", "5"}, &stderr)
	if err != nil || req.lease != 7 || !req.yes || req.waitSeconds != 5 {
		t.Fatalf("parse: %+v %v", req, err)
	}
}
