package main

import (
	"bytes"
	"strings"
	"testing"
)

// Two leases of one name can share a string, because the record hash has no lease in it.
// The tool must not tell the customer to remove a string that another lease still publishes.
func TestAStringAnotherLeaseStillUsesIsNotRemoved(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out); err != nil {
		t.Fatalf("declare lease 7: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "8", "--port", "8080"), &out); err != nil {
		t.Fatalf("declare lease 8: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "remove the older string of lease 7") {
		t.Fatalf("lease 7 still publishes the string lease 8 has just published; do not remove it:\n%s", out.String())
	}
}

// A resign of one lease leaves the older string in place while another lease still uses it.
func TestAResignKeepsAStringAnotherLeaseUses(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	for _, lease := range []string{"7", "8"} {
		if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", lease, "--port", "8080"), &out); err != nil {
			t.Fatalf("declare lease %s: %v\n%s", lease, err, out.String())
		}
	}
	copy(r.chain.present[:], r.rotated.PublicKey()[:32])
	r.wallet = r.rotated
	out.Reset()
	if err := runOwnResign(r.args("wallet", "--lease", "7"), &out); err != nil {
		t.Fatalf("resign lease 7: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "  the gateway has the new string: remove ") {
		t.Fatalf("lease 8 still publishes the old string; resign of lease 7 must not remove it:\n%s", out.String())
	}
}
