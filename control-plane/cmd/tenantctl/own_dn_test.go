package main

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/gateway"
)

var txtLine = regexp.MustCompile(`v=oi4 h=[0-9a-f]{64}`)

// DN57: a dry run keeps the salt, so the same string is printed every time.
func TestDN57DryRunsPrintTheSameStringTwice(t *testing.T) {
	r := newOwnTestRig(t)
	var first, second bytes.Buffer
	args := r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080", "--dry-run")
	if err := runOwnDeclare(args, &first); err != nil {
		t.Fatalf("first dry run: %v\n%s", err, first.String())
	}
	if err := runOwnDeclare(args, &second); err != nil {
		t.Fatalf("second dry run: %v\n%s", err, second.String())
	}
	a, b := txtLine.FindString(first.String()), txtLine.FindString(second.String())
	if a == "" || a != b {
		t.Fatalf("the printed string must be the same on every run: %q and %q", a, b)
	}
}

// DN58: a 202 is not done: nothing is stored, no older string is removed, the next run goes on.
func TestDN58A202IsNotDone(t *testing.T) {
	r := newOwnTestRig(t)
	r.noRecordAgreement = true
	var out bytes.Buffer
	err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out)
	if exit, ok := err.(exitCodeError); !ok || exit.code != ownNotOpenCode {
		t.Fatalf("declare: a 202 exits with code %d, got %v\n%s", ownNotOpenCode, err, out.String())
	}
	if !strings.Contains(out.String(), "not open yet") || strings.Contains(out.String(), "remove") {
		t.Fatalf("a 202 must say it is not open, and remove nothing:\n%s", out.String())
	}
	if e := r.state(t).Names["tenant.example.org"].Leases["7"]; e != nil {
		t.Fatal("a 202 must not store the declaration")
	}
}

// DN59: a lease that is over does not stop the withdrawal of the others.
func TestDN59AnOverLeaseDoesNotStopTheRest(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	for _, lease := range []string{"7", "8"} {
		if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", lease, "--port", "8080"), &out); err != nil {
			t.Fatalf("declare lease %s: %v\n%s", lease, err, out.String())
		}
	}
	delete(r.chain.leases, 7) // lease 7 is over; its name ends with it
	acct := hex.EncodeToString(r.chain.account[:])
	out.Reset()
	if err := runOwnWithdraw(r.args("wallet", "--name", "tenant.example.org", "--account", acct), &out); err != nil {
		t.Fatalf("withdraw whole name must go on past the lease that is over: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "skipped") || strings.Count(out.String(), "gateway answered 202") != 1 {
		t.Fatalf("lease 8 must be withdrawn and lease 7 reported as skipped:\n%s", out.String())
	}
}

var _ = os.Getenv
var _ = http.StatusOK
var _ gateway.LeaseFacts
