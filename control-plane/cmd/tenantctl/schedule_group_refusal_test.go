package main

import (
	"bytes"
	"strings"
	"testing"
)

// schedule-group refuses a bad mailbox before it reads the wallet or the chain, as submit does.
func TestScheduleGroupRefusesABadMailboxBeforePaying(t *testing.T) {
	cases := map[string]struct {
		mailboxes string
		want      string
	}{
		"not a URL":       {mailboxes: "ftp://mailbox.example:8081", want: "must start with http:// or https://"},
		"no CA for https": {mailboxes: "https://mailbox.example:8081", want: "--mailbox-ca is required"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			err := runScheduleGroup([]string{
				"--wallet", "no-such-wallet", "--chain", "http://127.0.0.1:1", "--mailboxes", tc.mailboxes,
				"--image", "docker.io/library/busybox@sha256:" + strings.Repeat("a", 64),
				"--cpu-millicores", "500", "--ram-mb", "128", "--storage-gb", "1", "--duration-blocks", "5000",
				"--replicas", "1",
			}, &out, &errOut)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a refusal containing %q before paying, got %v", tc.want, err)
			}
		})
	}
}
