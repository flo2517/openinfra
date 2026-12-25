package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// A chain read that fails is not an answer that the lease is over. The name must not be
// reported as ended, and the command must fail, naming the lease.
func TestAFailedChainReadIsNotAnEndedLease(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out); err != nil {
		t.Fatalf("declare: %v\n%s", err, out.String())
	}
	r.chain.readErr = errors.New("connection refused")
	acct := hex.EncodeToString(r.chain.account[:])
	out.Reset()
	err := runOwnWithdraw(r.args("wallet", "--name", "tenant.example.org", "--account", acct), &out)
	if err == nil || !strings.Contains(err.Error(), "7") {
		t.Fatalf("an unreadable chain must fail the withdrawal and name lease 7, got %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "skipped") {
		t.Fatalf("an RPC failure is not a lease that is over:\n%s", out.String())
	}
}
