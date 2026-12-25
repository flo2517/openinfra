package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuetls"
)

// fakeRenewer stands in for the node's check: it accepts only the provider it was given.
type fakeRenewer struct {
	provider [32]byte
	calls    int
	accepted *queuereplica.Certificate
}

func (f *fakeRenewer) RenewCertificate(c *queuereplica.Certificate) error {
	f.calls++
	if c.Provider != f.provider {
		return errors.New("another provider")
	}
	f.accepted = c
	return nil
}

// signedCert is a replica certificate for key, signed by the provider's key, ending at notAfter.
func signedCert(t *testing.T, genesis, provider [32]byte, provKey ed25519.PrivateKey, key [32]byte, notAfter time.Time) []byte {
	t.Helper()
	c := queuereplica.Certificate{Genesis: genesis, Provider: provider, NodeKey: key, Purpose: queuereplica.Purpose,
		IssuedAt: uint64(time.Now().Add(-time.Minute).Unix()), NotAfter: uint64(notAfter.Unix())}
	copy(c.Signature[:], ed25519.Sign(provKey, queuereplica.Message(c)))
	raw, err := queuereplica.MarshalCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeFile(t *testing.T, path string, raw []byte, mod time.Time) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

// A renewed file is taken when it passes the node's check; a half-written file or one the check refuses leaves
// the listener's leaf and the repair certificate as they were (ADR-084 Amendment 3, QG125).
func TestCertReloaderTakesAValidFileAndKeepsTheOldOnAFailure(t *testing.T) {
	dir := t.TempDir()
	signer, err := queuereplica.InitNodeKey(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	_, provKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var provider, genesis [32]byte
	copy(provider[:], provKey.Public().(ed25519.PublicKey))
	genesis[0] = 7
	now := time.Now()
	oldRaw := signedCert(t, genesis, provider, provKey, signer.PublicKey(), now.Add(time.Hour))
	oldRC, err := queuereplica.ParseCertificate(oldRaw)
	if err != nil {
		t.Fatal(err)
	}
	oldLeaf, err := queuetls.Leaf(signer.PrivateKey(), oldRC)
	if err != nil {
		t.Fatal(err)
	}
	st := &tlsState{}
	st.leaf.Store(&oldLeaf)
	wiring := &repairWiring{certRaw: oldRaw}
	certPath := filepath.Join(dir, "node.cert")
	writeFile(t, certPath, oldRaw, now.Add(-time.Hour))
	renewer := &fakeRenewer{provider: provider}
	r := &certReloader{path: certPath, signer: signer, node: renewer, wiring: wiring, tls: st,
		logf: func(string, ...any) {}}

	// 1. A renewed file that passes the check is taken everywhere.
	newRaw := signedCert(t, genesis, provider, provKey, signer.PublicKey(), now.Add(48*time.Hour))
	writeFile(t, certPath, newRaw, now)
	if err := r.reload(); err != nil {
		t.Fatalf("a valid renewal refused: %v", err)
	}
	if st.leaf.Load() == &oldLeaf {
		t.Fatal("the listener still presents the old leaf")
	}
	if string(wiring.cert()) != string(newRaw) {
		t.Fatal("the repair still signs with the old certificate")
	}
	if renewer.accepted == nil || renewer.accepted.NotAfter != uint64(now.Add(48*time.Hour).Unix()) {
		t.Fatal("the node was not asked to take the new certificate")
	}

	// 2. A half-written file is refused, and the current leaf and certificate stay.
	current := st.leaf.Load()
	half := newRaw[:len(newRaw)/2]
	writeFile(t, certPath, half, now.Add(time.Minute))
	if err := r.reload(); err == nil {
		t.Fatal("a half-written file was taken")
	}
	if st.leaf.Load() != current || string(wiring.cert()) != string(newRaw) {
		t.Fatal("a half-written file changed the current certificate")
	}

	// 3. A valid-looking file for another provider is refused by the node's check: nothing changes.
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	var otherProvider [32]byte
	copy(otherProvider[:], otherKey.Public().(ed25519.PublicKey))
	wrong := signedCert(t, genesis, otherProvider, otherKey, signer.PublicKey(), now.Add(48*time.Hour))
	writeFile(t, certPath, wrong, now.Add(2*time.Minute))
	calls := renewer.calls
	if err := r.reload(); err == nil {
		t.Fatal("a certificate of another provider was taken")
	}
	if renewer.calls != calls+1 {
		t.Fatal("the node's check was not asked about the file")
	}
	if st.leaf.Load() != current || string(wiring.cert()) != string(newRaw) {
		t.Fatal("a refused certificate changed the current one")
	}

	// 4. The same file is not checked again until it changes.
	if err := r.reload(); err != nil {
		t.Fatalf("an unchanged file was checked again: %v", err)
	}
	if renewer.calls != calls+1 {
		t.Fatal("an unchanged file was checked again")
	}
}
