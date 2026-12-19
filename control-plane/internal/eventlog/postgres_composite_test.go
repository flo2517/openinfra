package eventlog_test

// ADR-050 stage 1 against a real Postgres: a composite signature produced by a
// CompositeSigner is stored and exported intact, legacy entries stay NULL, and
// an unverifiable one on the provider-signed path is dropped, never stored.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/eventlog"
)

type compositeSigner struct {
	testSigner
	composite *compositesig.PrivateKey
}

func newCompositeSigner(t *testing.T) compositeSigner {
	t.Helper()
	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	return compositeSigner{
		testSigner: testSigner{public: private.Public().(ed25519.PublicKey), private: private},
		composite:  key,
	}
}

func (s compositeSigner) CompositePublicKey() []byte { return s.composite.PublicKey() }
func (s compositeSigner) SignComposite(payload []byte) ([]byte, error) {
	return s.composite.Sign(eventlog.CompositeContext, payload)
}

func TestControlPlaneSignedCompositeSignatureIsStoredAndExported(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	signer := newCompositeSigner(t)
	subjectID := []byte(uuid.NewString())

	appendEntry := func(signer eventlog.Signer, eventType string) eventlog.Entry {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		entry, err := repository.AppendControlPlaneSigned(ctx, tx, signer, eventlog.SubjectWorkloadLifecycle, subjectID, eventType, []byte(eventType), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return entry
	}
	first := appendEntry(signer, "SCHEDULING")
	// The same Ed25519 identity before it upgraded: a legacy entry in the
	// same chain (dual-accept, and an upgrade mid-history).
	appendEntry(signer.testSigner, "RUNNING")
	third := appendEntry(signer, "STOPPED")

	exported, err := repository.ExportSubject(ctx, eventlog.SubjectWorkloadLifecycle, subjectID, 0, 0)
	if err != nil || len(exported) != 3 {
		t.Fatalf("export = %d entries, %v", len(exported), err)
	}
	if !bytes.Equal(exported[0].CompositeSignature, first.CompositeSignature) || len(first.CompositeSignature) == 0 {
		t.Fatal("the composite signature was not stored and exported intact")
	}
	if exported[1].CompositeSignature != nil {
		t.Fatal("a legacy entry must export a nil composite signature, not an empty one")
	}
	if !bytes.Equal(exported[2].CompositeSignature, third.CompositeSignature) {
		t.Fatal("third entry's composite signature differs")
	}

	keys, err := eventlog.CompositeKeysFromList(signer.CompositePublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := eventlog.VerifyChainWith(exported, keys); err != nil {
		t.Fatalf("a mixed legacy/composite chain must verify end to end: %v", err)
	}

	// The schema bounds the column independently of the application.
	if _, err := pool.Exec(ctx, `UPDATE event_log SET composite_signature = $2 WHERE event_id = $1`, first.EventID[:], []byte("short")); err == nil {
		t.Fatal("schema accepted a composite signature of the wrong size")
	}
}

func TestProviderSignedCompositeSignatureIsDroppedNotStored(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	signer := newCompositeSigner(t)
	subjectID := []byte(uuid.NewString())
	// Sign attaches a composite signature; AppendProviderSigned cannot check
	// it against a registered composite key, so it must not persist it.
	entry := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, subjectID, 1, eventlog.ZeroHash, "RUNNING", []byte("c"), nil)
	if len(entry.CompositeSignature) == 0 {
		t.Fatal("test setup: expected a composite signature on the entry")
	}
	mustAppendProviderSigned(t, ctx, pool, repository, signer.testSigner, entry)

	exported, err := repository.ExportSubject(ctx, eventlog.SubjectWorkloadLifecycle, subjectID, 0, 0)
	if err != nil || len(exported) != 1 {
		t.Fatalf("export = %d entries, %v", len(exported), err)
	}
	if exported[0].CompositeSignature != nil {
		t.Fatal("an unverified composite signature was stored on the provider-signed path")
	}
	if err := eventlog.VerifyEntry(exported[0]); err != nil {
		t.Fatalf("the Ed25519 signature is what was verified and stored: %v", err)
	}
}
