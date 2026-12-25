package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// A declaration the gateway answers 202 to exits with its own code, so a script does not read it as done.
func TestANotOpenDeclareExitsWithItsOwnCode(t *testing.T) {
	r := newOwnTestRig(t)
	r.noRecordAgreement = true
	var out bytes.Buffer
	err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out)
	var exit exitCodeError
	if !errors.As(err, &exit) || exit.code != ownNotOpenCode {
		t.Fatalf("a 202 must exit with code %d, got %v\n%s", ownNotOpenCode, err, out.String())
	}
	if !strings.Contains(out.String(), "not open yet") {
		t.Fatalf("a 202 must still say it is not open:\n%s", out.String())
	}
}
