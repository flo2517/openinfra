package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	// The node's own check is what this test exercises; the signature check has its own test below.
	r := &certReloader{path: certPath, signer: signer, node: renewer, wiring: wiring, tls: st,
		logf: func(string, ...any) {}, verify: func(queuereplica.Certificate) error { return nil }}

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

// a renewal is checked as the start checks it. A date changed without a new signature is refused, and a
// failed read of the present key is tried again, not kept as seen.
func TestCertReloaderChecksTheSignatureUnderThePresentKey(t *testing.T) {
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
	keyUnread := true
	r := &certReloader{path: certPath, signer: signer, node: renewer, wiring: wiring, tls: st,
		logf: func(string, ...any) {}}
	r.verify = func(c queuereplica.Certificate) error {
		if keyUnread {
			return errKeyUnread
		}
		return queuereplica.Verify(c, genesis, provider, provider, time.Now())
	}

	// 1. The present key cannot be read: the renewal is not taken, and it is not kept as seen.
	newRaw := signedCert(t, genesis, provider, provKey, signer.PublicKey(), now.Add(48*time.Hour))
	writeFile(t, certPath, newRaw, now)
	if err := r.reload(); err == nil {
		t.Fatal("a renewal was taken without the present key")
	}
	keyUnread = false

	// 2. The same file is tried again once the key can be read, and is taken.
	if err := r.reload(); err != nil {
		t.Fatalf("a failed key read kept the file as seen: %v", err)
	}
	if renewer.accepted == nil {
		t.Fatal("the renewal was not taken after the key read succeeded")
	}

	// 3. A date changed in the signed file, without a new signature, is refused.
	bumped := oldRC
	bumped.NotAfter += 86400 * 3
	bumpedRaw, err := queuereplica.MarshalCertificate(bumped)
	if err != nil {
		t.Fatal(err)
	}
	current := st.leaf.Load()
	writeFile(t, certPath, bumpedRaw, now.Add(time.Minute))
	calls := renewer.calls
	if err := r.reload(); err == nil {
		t.Fatal("a certificate with a changed date and no new signature was taken")
	}
	if renewer.calls != calls {
		t.Fatal("the node was asked about a certificate that failed the signature check")
	}
	if st.leaf.Load() != current {
		t.Fatal("a refused certificate changed the listener's leaf")
	}
}

// A refusal that depends on the present key is not final: the same good file is taken once the key read matches,
// and the refusal is logged once while its reason stays the same.
func TestCertReloaderTakesTheSameFileOnceTheKeyMatches(t *testing.T) {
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
	certPath := filepath.Join(dir, "node.cert")
	writeFile(t, certPath, oldRaw, now.Add(-time.Hour))
	renewer := &fakeRenewer{provider: provider}
	// The node's finalized head is behind the rotation: the key read first gives the old key, then the new one.
	var presentKey [32]byte
	_, rotated, _ := ed25519.GenerateKey(rand.Reader)
	copy(presentKey[:], rotated.Public().(ed25519.PublicKey))
	var logs []string
	r := &certReloader{path: certPath, signer: signer, node: renewer, wiring: &repairWiring{certRaw: oldRaw}, tls: st, loaded: true,
		logf: func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }}
	r.verify = func(c queuereplica.Certificate) error {
		return queuereplica.Verify(c, genesis, provider, presentKey, time.Now())
	}

	newRaw := signedCert(t, genesis, provider, provKey, signer.PublicKey(), now.Add(48*time.Hour))
	writeFile(t, certPath, newRaw, now)
	// Pass 1 and 2: the key the reader gives does not verify the certificate. Refused, and not stamped.
	for pass := 1; pass <= 2; pass++ {
		if err := r.reload(); err == nil {
			t.Fatalf("pass %d: a certificate that does not verify under the key read was taken", pass)
		}
	}
	if renewer.calls != 0 {
		t.Fatal("the node was asked about a certificate that was refused by the key check")
	}
	// Pass 3: the key read now matches the certificate. The same file is taken.
	presentKey = provider
	if err := r.reload(); err != nil {
		t.Fatalf("the same file was not taken once the key matched: %v", err)
	}
	if renewer.accepted == nil || renewer.accepted.NotAfter != uint64(now.Add(48*time.Hour).Unix()) {
		t.Fatal("the node was not asked to take the renewed certificate")
	}
	// The refusals were returned to the caller, which logs them once per reason; the reloader logs only the success.
	if len(logs) != 1 || !strings.Contains(logs[0], "renewed") {
		t.Fatalf("logs = %q, want only the renewal line", logs)
	}
}

// QG206: a certificate replaced between the start's stamp and its first read is taken at the next round. The
// stamp is taken before the read, so the replacement differs from it.
func TestCertReloaderTakesAFileReplacedDuringTheStart(t *testing.T) {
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
	certPath := filepath.Join(dir, "node.cert")
	writeFile(t, certPath, oldRaw, now.Add(-time.Hour))

	// The start stamps the file, then reads it (the old certificate), and in between the file is replaced.
	stamp, err := certFileStamp(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(certPath); err != nil {
		t.Fatal(err)
	}
	newRaw := signedCert(t, genesis, provider, provKey, signer.PublicKey(), now.Add(48*time.Hour))
	writeFile(t, certPath, newRaw, now.Add(time.Second))

	renewer := &fakeRenewer{provider: provider}
	r := &certReloader{path: certPath, signer: signer, node: renewer, wiring: &repairWiring{certRaw: oldRaw}, tls: st,
		logf: func(string, ...any) {}, verify: func(queuereplica.Certificate) error { return nil }}
	r.markLoadedAt(stamp)
	if err := r.reload(); err != nil {
		t.Fatalf("the replacement made during the start was not taken: %v", err)
	}
	if st.leaf.Load() == &oldLeaf {
		t.Fatal("the node still presents the certificate that ends; the replacement was never taken")
	}
}
