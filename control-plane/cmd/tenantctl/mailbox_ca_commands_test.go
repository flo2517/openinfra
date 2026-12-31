package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// The three commands that write to a mailbox refuse an https one without its certificate, however its scheme is
// written, before they read a wallet or the network.
func TestACommandNeedsTheCertificateOfAnHTTPSMailbox(t *testing.T) {
	for _, mailbox := range []string{"https://mailbox.example:8443", "HTTPS://mailbox.example:8443"} {
		for name, run := range map[string]func() error{
			"put-envelope": func() error {
				return runPutEnvelope([]string{"--wallet", "no-such-wallet", "--chain", "http://127.0.0.1:1", "--mailbox", mailbox,
					"--lease-id", "1", "--envelope", "no-such-envelope"})
			},
			"secret-update": func() error {
				return runSecretUpdate([]string{"--wallet", "no-such-wallet", "--tsi-seed", "none", "--chain", "http://127.0.0.1:1", "--mailbox", mailbox,
					"--lease-id", "1", "--secret-name", "TOKEN", "--value-file", "none", "--version", "2", "--not-after", "9"})
			},
			"images publish-part": func() error {
				return runPublishPart([]string{"--wallet", "no-such-wallet", "--key", "none", "--index", "none", "--root", "none", "--chain", "http://127.0.0.1:1",
					"--lease", "1", "--list", "none", "--nodes", "none", "--mailbox", mailbox}, io.Discard, io.Discard)
			},
		} {
			if err := run(); err == nil || !strings.Contains(err.Error(), "--mailbox-ca is required") {
				t.Fatalf("%s to %s: want the refusal for the certificate, got %v", name, mailbox, err)
			}
		}
	}
}

func TestOneMailboxIsOneAddress(t *testing.T) {
	plain := &http.Client{}
	if client, err := oneMailboxClient("http://127.0.0.1:8081", "", plain); err != nil || client != plain {
		t.Fatalf("an http mailbox takes the plain client: %v", err)
	}
	for _, address := range []string{" https://mailbox.example:8443", "http://127.0.0.1:1,http://127.0.0.1:2", ""} {
		if _, err := oneMailboxClient(address, "", plain); err == nil {
			t.Fatalf("%q was taken for one mailbox", address)
		}
	}
}
