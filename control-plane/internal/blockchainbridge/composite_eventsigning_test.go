package blockchainbridge

// ADR-050 stage 1: the Registrar's composite identity for event-log signing.

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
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

// The seed is as sensitive as the bridge key: an existing file that group or
// others can access is refused, like ssh refuses a loose private key.
func TestLoadCompositeIdentityRefusesALooselyProtectedSeed(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o666, 0o700 | 0o010} {
		registrar := newTestRegistrar(t)
		seedPath := filepath.Join(t.TempDir(), "signer.key.mldsa")
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(seedPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(seedPath, mode); err != nil {
			t.Fatal(err)
		}
		err := registrar.LoadCompositeIdentity(seedPath)
		if err == nil || !strings.Contains(err.Error(), "group or others") {
			t.Errorf("mode %#o: err = %v, want a refusal naming group or others", mode, err)
		}
		if registrar.CompositePublicKey() != nil {
			t.Errorf("mode %#o: a refused seed must leave the Registrar legacy", mode)
		}
		if got, _ := os.ReadFile(seedPath); string(got) != string(seed) {
			t.Errorf("mode %#o: a refused seed file must not be modified", mode)
		}
	}
}

func TestLoadCompositeIdentityAcceptsOwnerOnlyModes(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o400} {
		registrar := newTestRegistrar(t)
		seedPath := filepath.Join(t.TempDir(), "signer.key.mldsa")
		if err := os.WriteFile(seedPath, make([]byte, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(seedPath, mode); err != nil {
			t.Fatal(err)
		}
		if err := registrar.LoadCompositeIdentity(seedPath); err != nil {
			t.Errorf("mode %#o: %v", mode, err)
		}
	}
}

func TestLoadCompositeIdentityRefusesANonRegularSeedPath(t *testing.T) {
	registrar := newTestRegistrar(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := registrar.LoadCompositeIdentity(dir); err == nil {
		t.Fatal("a directory must not be accepted as a seed file")
	}
}

// Creation is durable and atomic: the file appears fully written with mode
// 0600, no temporary file is left behind, and a seed that appears first (a
// concurrent start) is used, never replaced.
func TestLoadCompositeIdentityCreatesAtomicallyAndNeverReplaces(t *testing.T) {
	registrar := newTestRegistrar(t)
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "signer.key.mldsa")
	if err := registrar.LoadCompositeIdentity(seedPath); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "signer.key.mldsa" {
		t.Fatalf("directory = %v, want only the seed file (no temporary file left behind)", entries)
	}
	if got, _ := os.ReadFile(seedPath); len(got) != 32 {
		t.Fatalf("seed file is %d bytes, want 32", len(got))
	}

	// CreateSeedFile never replaces an existing file.
	before, _ := os.ReadFile(seedPath)
	if err := compositesig.CreateSeedFile(seedPath, make([]byte, 32)); err != nil {
		t.Fatalf("CreateSeedFile over an existing seed: %v", err)
	}
	after, _ := os.ReadFile(seedPath)
	if string(before) != string(after) {
		t.Fatal("an existing seed file was replaced")
	}
	if left, _ := filepath.Glob(seedPath + ".tmp-*"); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}
