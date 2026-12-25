package queuetls

import (
	"crypto/tls"
	"testing"
)

// The handshake takes the leaf current at that moment, so a renewed leaf serves the next connection.
func TestReloadingServerConfigServesTheCurrentLeaf(t *testing.T) {
	first := &tls.Certificate{}
	second := &tls.Certificate{}
	current := first
	cfg := ReloadingServerConfig(func() *tls.Certificate { return current })
	got, err := cfg.GetCertificate(nil)
	if err != nil || got != first {
		t.Fatalf("before the renewal: %v %v", got, err)
	}
	current = second
	got, err = cfg.GetCertificate(nil)
	if err != nil || got != second {
		t.Fatalf("after the renewal the old leaf is still served: %v %v", got, err)
	}
	current = nil
	if _, err := cfg.GetCertificate(nil); err == nil {
		t.Fatal("no current leaf must refuse the handshake")
	}
	if cfg.ClientAuth != tls.NoClientCert || cfg.MinVersion != tls.VersionTLS13 {
		t.Fatal("the reloading config must keep TLS 1.3 and ask for no client certificate")
	}
}
