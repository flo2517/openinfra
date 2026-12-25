package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestEscrowRefundRefusesBeforeTheWindowAndNamesTheBlock(t *testing.T) {
	state := blockchainbridge.EscrowRefundState{Found: true, State: "Funded", Head: 100, FundedAt: 50}
	done, err := escrowRefundDecision(state, 7, false)
	if done || err == nil || !strings.Contains(err.Error(), "block 28850") || !strings.Contains(err.Error(), "--send-anyway") {
		t.Fatalf("early refund: done=%v err=%v", done, err)
	}
	if _, err := escrowRefundDecision(state, 7, true); err != nil {
		t.Fatalf("send-anyway must let an early call through: %v", err)
	}
}

func TestEscrowRefundAfterTheWindowIsSent(t *testing.T) {
	state := blockchainbridge.EscrowRefundState{Found: true, State: "Funded", Head: 28850, FundedAt: 50}
	if done, err := escrowRefundDecision(state, 7, false); done || err != nil {
		t.Fatalf("after the window: done=%v err=%v", done, err)
	}
}

func TestEscrowRefundIsDoneOnceRefundedAndRefusedWithoutAnEscrow(t *testing.T) {
	refunded := blockchainbridge.EscrowRefundState{Found: true, State: "Refunded"}
	if done, err := escrowRefundDecision(refunded, 7, false); !done || err != nil {
		t.Fatalf("refunded twice: done=%v err=%v", done, err)
	}
	if _, err := escrowRefundDecision(blockchainbridge.EscrowRefundState{}, 7, false); err == nil {
		t.Fatal("no escrow must be refused")
	}
	completed := blockchainbridge.EscrowRefundState{Found: true, State: "Completed"}
	if _, err := escrowRefundDecision(completed, 7, false); err == nil {
		t.Fatal("a completed escrow is not refunded here")
	}
}

func TestParseEscrowRefundNeedsItsFlags(t *testing.T) {
	var stderr bytes.Buffer
	if _, err := parseEscrowRefund([]string{"--wallet", "w", "--chain", "c"}, &stderr); err == nil {
		t.Fatal("missing --lease-id must be refused")
	}
	req, err := parseEscrowRefund([]string{"--wallet", "w", "--chain", "c", "--lease-id", "7", "--yes"}, &stderr)
	if err != nil || req.lease != 7 || !req.yes {
		t.Fatalf("parse: %+v %v", req, err)
	}
}
