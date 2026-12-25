package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The limits are required and above zero: a grant is never unlimited.
func TestTheLogLimitsAreRequiredAboveZero(t *testing.T) {
	if err := logsGrantLimits(0, 10); err == nil {
		t.Fatal("a zero day limit passed")
	}
	if err := logsGrantLimits(10, 0); err == nil {
		t.Fatal("a zero total limit passed")
	}
	if err := logsGrantLimits(10, 100); err != nil {
		t.Fatalf("two limits above zero were refused: %v", err)
	}
}

// A copy that still holds a valid grant is sent again as the bytes it was sent as, not signed again; --renew
// signs a new one; an expired copy or no copy is a new grant.
func TestAValidCopyIsSentAgainNotSignedAgain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "grant.json")
	if resend, _, err := copyToResend(path, 100, false); err != nil || resend != nil {
		t.Fatalf("no copy: resend=%v err=%v", resend, err)
	}
	blob, _ := json.Marshal(logGrantCopy{Lease: 7, Expiry: 500, Frame: "aa", FrameSignature: "bb", NotAfter: 77})
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	resend, notAfter, err := copyToResend(path, 100, false)
	if err != nil || resend == nil || resend.Frame != "aa" || notAfter != 77 {
		t.Fatalf("a valid copy is not sent again: %+v %d %v", resend, notAfter, err)
	}
	if resend, notAfter, err := copyToResend(path, 100, true); err != nil || resend != nil || notAfter != 77 {
		t.Fatalf("--renew did not sign a new grant past the old not_after: %+v %d %v", resend, notAfter, err)
	}
	if resend, _, err := copyToResend(path, 600, false); err != nil || resend != nil {
		t.Fatalf("an expired copy was sent again: %v", err)
	}
	blob, _ = json.Marshal(logGrantCopy{Lease: 7, Expiry: 500})
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyToResend(path, 100, false); err == nil {
		t.Fatal("a valid copy with no sent frame was accepted without --renew")
	}
}

// A copy that is not valid JSON is an error, not a silent new grant.
func TestAnUnreadableCopyIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyToResend(path, 100, false); err == nil {
		t.Fatal("a broken copy passed")
	}
}

// The printed retry command keeps the grant copy it was given: the retry reads and writes the same file.
func TestTheRetryCommandKeepsTheCopy(t *testing.T) {
	cmd := logsGrantRetryCommand(7, logsGrantRetry{logKey: "k", chain: "c", mailboxes: "m", dayBytes: 1, totalBytes: 2, copyPath: "/x/copy.json"})
	if !strings.Contains(cmd, "--copy /x/copy.json") {
		t.Fatalf("the retry command drops the copy: %s", cmd)
	}
}
