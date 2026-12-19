package blockchainbridge

// ADR-050 stage 1: the Registrar's composite identity for event-log signing.

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/eventlog"
)

var _ eventlog.CompositeSigner = (*Registrar)(nil)

func newTestRegistrar(t *testing.T) *Registrar {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registrar := &Registrar{privateKey: privateKey}
	copy(registrar.account[:], publicKey)
	return registrar
}

func TestEventlogCompositeContextMatchesTheEventlogPackage(t *testing.T) {
	if eventlogCompositeContext != eventlog.CompositeContext {
		t.Fatalf("eventlogCompositeContext = %q, eventlog.CompositeContext = %q", eventlogCompositeContext, eventlog.CompositeContext)
	}
}

func TestRegistrarWithoutACompositeIdentitySignsLegacyEntries(t *testing.T) {
	registrar := newTestRegistrar(t)
	if registrar.CompositePublicKey() != nil {
		t.Fatal("no composite identity configured: CompositePublicKey must be nil")
	}
	entry := eventlog.Sign(registrar, eventlog.SubjectWorkloadLifecycle, []byte("w"), 1, eventlog.ZeroHash, "SCHEDULING", nil, nil)
	if len(entry.CompositeSignature) != 0 {
		t.Fatal("a Registrar without a composite identity must produce a legacy entry")
	}
	if err := eventlog.VerifyEntry(entry); err != nil {
		t.Fatal(err)
	}
}

func TestLoadCompositeIdentityCreatesOnceAndReuses(t *testing.T) {
	registrar := newTestRegistrar(t)
	seedPath := filepath.Join(t.TempDir(), "signer.key.mldsa")
	if err := registrar.LoadCompositeIdentity(seedPath); err != nil {
		t.Fatalf("first load: %v", err)
	}
	info, err := os.Stat(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("seed file mode = %v, want 0600", info.Mode().Perm())
	}
	first := registrar.CompositePublicKey()
	if string(first[:ed25519.PublicKeySize]) != string(registrar.account[:]) {
		t.Fatal("the composite key's Ed25519 half must be the bridge account")
	}

	// A restart (same bridge key, same seed file) yields the same identity.
	restarted := &Registrar{privateKey: registrar.privateKey, account: registrar.account}
	if err := restarted.LoadCompositeIdentity(seedPath); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if string(restarted.CompositePublicKey()) != string(first) {
		t.Fatal("reloading the seed file changed the composite identity")
	}

	// An entry signed by the Registrar verifies end to end.
	entry := eventlog.Sign(registrar, eventlog.SubjectWorkloadLifecycle, []byte("w"), 1, eventlog.ZeroHash, "SCHEDULING", nil, nil)
	keys, err := eventlog.CompositeKeysFromList(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(entry.CompositeSignature) == 0 {
		t.Fatal("expected a composite signature")
	}
	if err := eventlog.VerifyEntryWith(entry, keys); err != nil {
		t.Fatalf("composite entry: %v", err)
	}
}

func TestLoadCompositeIdentityRefusesABadSeedFile(t *testing.T) {
	registrar := newTestRegistrar(t)
	seedPath := filepath.Join(t.TempDir(), "signer.key.mldsa")
	if err := os.WriteFile(seedPath, []byte("too short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := registrar.LoadCompositeIdentity(seedPath); err == nil {
		t.Fatal("a wrong-sized seed file must be an error, not a silent regeneration")
	}
	if got, _ := os.ReadFile(seedPath); string(got) != "too short" {
		t.Fatal("an existing seed file must never be overwritten")
	}
	if registrar.CompositePublicKey() != nil {
		t.Fatal("a failed load must leave the Registrar legacy")
	}
}

func TestSetCompositeIdentityRefusesAnotherAccount(t *testing.T) {
	registrar := newTestRegistrar(t)
	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	foreign, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := registrar.SetCompositeIdentity(foreign); err == nil {
		t.Fatal("a composite identity not built on the bridge account must be refused")
	}
}
