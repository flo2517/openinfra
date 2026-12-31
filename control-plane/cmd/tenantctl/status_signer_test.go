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

// After a key rotation the account's present key is the signer; the gateway answers it.
func TestTheRotatedPresentKeyGetsTheStatus(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out); err != nil {
		t.Fatalf("declare: %v\n%s", err, out.String())
	}
	copy(r.chain.present[:], r.rotated.PublicKey()[:32])
	issuedAt := time.Now().Unix() // one value for the signature and the body
	msg, err := ownname.StatusMessage("tenant.example.org", 7, r.genesis, r.gateway, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := r.rotated.Sign(ownname.StatusContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"name": "tenant.example.org", "lease": 7,
		"genesis": hex.EncodeToString(r.genesis[:]), "gateway": hex.EncodeToString(r.gateway[:]),
		"issued_at": issuedAt,
		"key":       hex.EncodeToString(r.rotated.PublicKey()),
		"signature": hex.EncodeToString(sig),
	})
	status, _, err := postOwnStatus(r.intake.URL, body)
	if err != nil || status != http.StatusOK {
		t.Fatalf("the present key after a rotation must get the answer, got %d %v", status, err)
	}
}

// A string the gateway has not seen is not kept, so the answer is closed, never waiting.
func TestAnUnseenStringIsClosedNotWaiting(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	r.noRecordAgreement = true
	// The gateway has not seen the string yet: the declare exits with ownNotOpenCode, nothing is stored.
	if err := runOwnDeclare(r.args("wallet", "--name", "unseen.example.org", "--lease", "7", "--port", "8080"), &out); err == nil {
		t.Fatalf("declare: a 202 must not exit 0\n%s", out.String())
	}
	out.Reset()
	if err := runOwnGatewayStatus(parseStatusFlags(t, statusArgs(r, "wallet", "unseen.example.org", "7")), &out); err != nil {
		t.Fatalf("status: %v", err)
	}
	if !strings.Contains(out.String(), "lease 7: closed") || !strings.Contains(out.String(), "nothing kept") {
		t.Fatalf("an unseen string is closed with the reason 'nothing kept':\n%s", out.String())
	}
}
