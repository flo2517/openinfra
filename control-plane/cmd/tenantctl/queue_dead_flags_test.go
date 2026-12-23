package main

import (
	"strings"
	"testing"
)

// QG15 and QG18: a dead-letter settle combined with a quorum flag would acknowledge
// the message on the quorum path, which cannot be undone. Both are refused.
func TestDeadLetterRefusesQuorumFlags(t *testing.T) {
	if err := checkDeadLetterAckFlags(true, "bundle.json", 0); err == nil || !strings.Contains(err.Error(), "--bundle") {
		t.Fatalf("--dead-letter with --bundle must be refused, got %v", err)
	}
	if err := checkDeadLetterAckFlags(true, "", 2); err == nil || !strings.Contains(err.Error(), "--replica") {
		t.Fatalf("--dead-letter with --replica must be refused, got %v", err)
	}
}

// The single-node dead-letter settle and a plain quorum ack are both still allowed.
func TestDeadLetterAllowsSingleNodeAndPlainQuorumAck(t *testing.T) {
	if err := checkDeadLetterAckFlags(true, "", 0); err != nil {
		t.Fatalf("single-node dead-letter settle must pass, got %v", err)
	}
	if err := checkDeadLetterAckFlags(false, "bundle.json", 3); err != nil {
		t.Fatalf("a plain quorum ack must pass, got %v", err)
	}
}
