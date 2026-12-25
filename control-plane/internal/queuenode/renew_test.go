package queuenode

import (
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuereplica"
)

// A renewed certificate takes effect at once, and a refused one leaves the current certificate in place.
func TestRenewCertificateSwitchesOnlyForAValidOne(t *testing.T) {
	f := newFixture(t)
	st, state := separateStore(t, f)
	signer, err := InitReplica(st, queuereplica.NodeKeyPath(state))
	if err != nil {
		t.Fatal(err)
	}
	old := certFor(t, f, signer)
	n, err := New(Config{Enabled: true, ListenAddr: "127.0.0.1:0", Store: st, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, ReplayDir: f.replay, Admissions: f.admissions,
		Registry: f.registry, Signer: signer, Certificate: old, Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}

	renewed := *old
	renewed.NotAfter = old.NotAfter + 86400
	if err := n.RenewCertificate(&renewed); err != nil {
		t.Fatalf("a valid renewal refused: %v", err)
	}
	if n.Certificate().NotAfter != renewed.NotAfter {
		t.Fatal("the renewal did not take effect")
	}

	for _, c := range []struct {
		name string
		edit func(*queuereplica.Certificate)
	}{
		{"another provider", func(c *queuereplica.Certificate) { c.Provider = [32]byte{7} }},
		{"another chain", func(c *queuereplica.Certificate) { c.Genesis = [32]byte{8} }},
		{"another node key", func(c *queuereplica.Certificate) { c.NodeKey = [32]byte{6} }},
		{"already ended", func(c *queuereplica.Certificate) { c.NotAfter = uint64(f.now.Unix()) }},
	} {
		bad := renewed
		c.edit(&bad)
		if err := n.RenewCertificate(&bad); err == nil {
			t.Fatalf("%s: a refused renewal was accepted", c.name)
		}
		if n.Certificate().NotAfter != renewed.NotAfter || n.Certificate().Provider != old.Provider {
			t.Fatalf("%s: the current certificate changed after a refusal", c.name)
		}
	}
}
