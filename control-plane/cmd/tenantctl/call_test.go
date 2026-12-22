package main

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

func TestCallRefusesWhatItCannotDecodeBeforeAnyPrompt(t *testing.T) {
	var out, errOut bytes.Buffer
	missing := filepath.Join(t.TempDir(), "no-wallet")
	cases := map[string]string{
		"not hex":        "zz",
		"odd length":     "0c0",
		"unknown call":   "0000",
		"leftover bytes": hex.EncodeToString(append(tenantclient.EncodeRequestCompletionCall(1), 0xee)),
	}
	for name, h := range cases {
		errOut.Reset()
		err := runCall([]string{"--call-hex", h, "--wallet", missing, "--chain", "http://127.0.0.1:9944"}, strings.NewReader("yes\n"), &out, &errOut)
		if err == nil {
			t.Errorf("%s: no error", name)
		}
		if strings.Contains(errOut.String(), "Type yes") {
			t.Errorf("%s: the confirmation was asked for a call that must be refused", name)
		}
	}
}

func TestCallShowsEveryArgumentThenSignsNothingWithoutYes(t *testing.T) {
	var out, errOut bytes.Buffer
	h := hex.EncodeToString(tenantclient.EncodeRequestCompletionCall(7))
	err := runCall([]string{"--call-hex", "0x" + h, "--wallet", filepath.Join(t.TempDir(), "no-wallet"), "--chain", "http://127.0.0.1:9944"},
		strings.NewReader("no\n"), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("err = %v, want a refusal to confirm", err)
	}
	for _, want := range []string{"The call to sign: request_completion", "lease_id = 7", "Type yes"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("the summary lacks %q:\n%s", want, errOut.String())
		}
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q; nothing must be submitted", out.String())
	}
}

func TestCallWithYesReachesTheWalletOnlyAfterConfirmation(t *testing.T) {
	var out, errOut bytes.Buffer
	h := hex.EncodeToString(tenantclient.EncodeRequestCompletionCall(7))
	err := runCall([]string{"--call-hex", h, "--wallet", filepath.Join(t.TempDir(), "no-wallet"), "--chain", "http://127.0.0.1:9944"},
		strings.NewReader("yes\n"), &out, &errOut)
	if err == nil || strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("err = %v, want the wallet step to fail after a confirmed yes", err)
	}
}
