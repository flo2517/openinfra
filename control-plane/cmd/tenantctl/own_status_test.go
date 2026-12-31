package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/ownname"
)

func statusArgs(r *ownTestRig, wallet, name, lease string) []string {
	return []string{
		"--wallet", wallet, "--name", name, "--lease", lease,
		"--genesis", hex.EncodeToString(r.genesis[:]), "--gateway", hex.EncodeToString(r.gateway[:]),
		"--chain", "http://127.0.0.1:9944", "--intake", r.intake.URL, "--dns", "127.0.0.1:53",
	}
}

// TestStatusSaysOpenWaitingOrClosedPerLease asks the real intake what it does with each lease.
func TestStatusSaysOpenWaitingOrClosedPerLease(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out); err != nil {
		t.Fatalf("declare: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := runOwnGatewayStatus(parseStatusFlags(t, statusArgs(r, "wallet", "tenant.example.org", "7")), &out); err != nil {
		t.Fatalf("status: %v", err)
	}
	if !strings.Contains(out.String(), "open") {
		t.Fatalf("a declared and routed name is open:\n%s", out.String())
	}

	// A string the gateway has not seen is not kept: closed, with the reason.
	r.noRecordAgreement = true
	// The gateway has not seen the string yet: the declare exits with ownNotOpenCode, nothing is stored.
	if err := runOwnDeclare(r.args("wallet", "--name", "unseen.example.org", "--lease", "7", "--port", "8080"), &out); err == nil {
		t.Fatalf("declare unseen: a 202 must not exit 0\n%s", out.String())
	}
	out.Reset()
	if err := runOwnGatewayStatus(parseStatusFlags(t, statusArgs(r, "wallet", "unseen.example.org", "7")), &out); err != nil {
		t.Fatalf("status unseen: %v", err)
	}
	if !strings.Contains(out.String(), "lease 7: closed") || !strings.Contains(out.String(), "nothing kept") {
		t.Fatalf("an unseen string is closed, with the reason:\n%s", out.String())
	}

	// No declaration of lease 8: closed, with the reason.
	out.Reset()
	if err := runOwnGatewayStatus(parseStatusFlags(t, statusArgs(r, "wallet", "tenant.example.org", "8")), &out); err != nil {
		t.Fatalf("status closed: %v", err)
	}
	if !strings.Contains(out.String(), "closed") || !strings.Contains(out.String(), "nothing kept") {
		t.Fatalf("a lease without declaration is closed, with the reason:\n%s", out.String())
	}
}

// TestStatusIsOnlyForThePresentKey: a retired key gets no answer, from the tool or from the gateway.
func TestStatusIsOnlyForThePresentKey(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out); err != nil {
		t.Fatalf("declare: %v\n%s", err, out.String())
	}
	// Rotate: the old wallet no longer holds the present key.
	copy(r.chain.present[:], r.rotated.PublicKey()[:32])
	if err := runOwnGatewayStatus(parseStatusFlags(t, statusArgs(r, "wallet", "tenant.example.org", "7")), &out); err == nil {
		t.Fatal("the tool must refuse a status request with the retired key")
	}
	// The gateway refuses a request the tool did not check: signed with the retired key.
	issuedAt := time.Now().Unix() // one value for the signature and the body
	msg, err := ownname.StatusMessage("tenant.example.org", 7, r.genesis, r.gateway, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := r.wallet.Sign(ownname.StatusContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"name": "tenant.example.org", "lease": 7,
		"genesis": hex.EncodeToString(r.genesis[:]), "gateway": hex.EncodeToString(r.gateway[:]),
		"issued_at": issuedAt,
		"key":       hex.EncodeToString(r.wallet.PublicKey()),
		"signature": hex.EncodeToString(sig),
	})
	status, _, err := postOwnStatus(r.intake.URL, body)
	if err != nil || status != http.StatusForbidden {
		t.Fatalf("the gateway must answer 403 to a retired key, got %d %v", status, err)
	}
}

func parseStatusFlags(t *testing.T, args []string) *ownFlags {
	t.Helper()
	f := newOwnFlags("status")
	if err := f.fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return f
}
