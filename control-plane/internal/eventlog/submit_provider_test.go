package eventlog_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/eventlog"
)

// anchorStub answers the ADR-039 §5 anchor question with a fixed result.
type anchorStub struct {
	anchored bool
	err      error
}

func (a anchorStub) LeaseExistsAtBlock(uint64, [32]byte) (bool, error) { return a.anchored, a.err }

// seedProviderWorkload registers a provider with signer's key and a RUNNING
// workload held by it. It returns the workload id as the event subject.
func seedProviderWorkload(t *testing.T, ctx context.Context, pool *pgxpool.Pool, providerID string, signer testSigner) string {
	t.Helper()
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, agent_endpoint, capabilities, status, registered_at)
		VALUES ($1, $2, '1', '0.1.0', '', '{}', 0, now())`, providerID, publicKeyBytes(signer)); err != nil {
		t.Fatalf("seed provider: %v", err)
	}
	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'eventlog-test-owner')`, ownerID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	workloadID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        provider_id, lease_id, container_id)
		VALUES ($1,$2,$3,$4,$5,'test-image','RUNNING',$6,nextval('workload_lease_id_seq'),'container-1')`,
		workloadID, uuid.NewString(), ownerID, bytes.Repeat([]byte{0x01}, 32), []byte("definition"), providerID); err != nil {
		t.Fatalf("seed workload: %v", err)
	}
	return workloadID
}

func publicKeyBytes(signer testSigner) []byte {
	key := signer.PublicKey()
	return key[:]
}

func countRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func providerEntry(t *testing.T, signer testSigner, subjectID string, anchor *eventlog.ChainAnchor) eventlog.Entry {
	t.Helper()
	return eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte(subjectID), 1, eventlog.ZeroHash, "RUNNING", []byte(`{"state":"RUNNING"}`), anchor)
}

// TestSubmitProviderSignedStoresAnOwnedAnchoredEntry is the happy path the
// quarantine cases below are measured against.
func TestSubmitProviderSignedStoresAnOwnedAnchoredEntry(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := providerEntry(t, signer, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	if err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey()); err != nil {
		t.Fatalf("SubmitProviderSigned() = %v, want nil", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 1 {
		t.Fatalf("event_log rows = %d, want 1", n)
	}
}

// TestSubmitProviderSignedQuarantinesAnUnfinalizedAnchor checks that an
// anchor the chain does not confirm is recorded and nothing is stored.
func TestSubmitProviderSignedQuarantinesAnUnfinalizedAnchor(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: false})

	entry := providerEntry(t, signer, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey())
	var rejected *eventlog.ErrRejected
	if !errors.As(err, &rejected) || !errors.Is(rejected.Reason, eventlog.ErrAnchorNotFinalized) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrRejected(ErrAnchorNotFinalized)", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 0 {
		t.Fatalf("event_log rows = %d after a quarantined anchor, want 0", n)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log_rejections`); n != 1 {
		t.Fatalf("event_log_rejections rows = %d, want 1", n)
	}
}

// TestSubmitProviderSignedFailsClosedWhenTheAnchorCannotBeChecked checks that
// a node outage stores nothing and records no rejection, since the entry was
// never judged.
func TestSubmitProviderSignedFailsClosedWhenTheAnchorCannotBeChecked(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{err: errors.New("node unreachable")})

	entry := providerEntry(t, signer, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey())
	if !errors.Is(err, eventlog.ErrAnchorCheckUnavailable) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrAnchorCheckUnavailable", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 0 {
		t.Fatalf("event_log rows = %d, want 0", n)
	}
}

// TestSubmitProviderSignedRefusesAnotherProvidersWorkload checks that a
// provider cannot append to a workload it does not hold. The refusal is
// recorded as a rejection, and nothing is stored.
func TestSubmitProviderSignedRefusesAnotherProvidersWorkload(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	owner := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", owner)
	intruder := newTestSigner(t)
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, agent_endpoint, capabilities, status, registered_at)
		VALUES ('provider-b', $1, '1', '0.1.0', '', '{}', 0, now())`, publicKeyBytes(intruder)); err != nil {
		t.Fatalf("seed second provider: %v", err)
	}
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := providerEntry(t, intruder, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	err := repository.SubmitProviderSigned(ctx, "provider-b", entry, intruder.PublicKey())
	var rejected *eventlog.ErrRejected
	if !errors.As(err, &rejected) || !errors.Is(rejected.Reason, eventlog.ErrNotSubjectOwner) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrRejected(ErrNotSubjectOwner)", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 0 {
		t.Fatalf("event_log rows = %d after a refused append, want 0", n)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log_rejections`); n != 1 {
		t.Fatalf("event_log_rejections rows = %d, want 1", n)
	}
}

// attestedEntry signs a PROVIDER_ATTESTED entry about workloadID, whose
// subject_id names providerID as the chain owner.
func attestedEntry(t *testing.T, signer testSigner, subjectID string, anchor *eventlog.ChainAnchor) eventlog.Entry {
	t.Helper()
	return eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte(subjectID), 1, eventlog.ZeroHash, "RUNNING", []byte(`{"state":"RUNNING"}`), anchor)
}

// TestSubmitProviderSignedStoresAProviderAttestedEntry checks ADR-039 Amendment 1's
// per-provider subject: the owning provider appends to its own chain.
func TestSubmitProviderSignedStoresAProviderAttestedEntry(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := attestedEntry(t, signer, "provider-a:"+workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	if err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey()); err != nil {
		t.Fatalf("SubmitProviderSigned() = %v, want nil", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log WHERE subject_type = 'PROVIDER_ATTESTED'`); n != 1 {
		t.Fatalf("PROVIDER_ATTESTED rows = %d, want 1", n)
	}
}

// TestSubmitProviderSignedRefusesAnotherProvidersAttestationChain checks that
// a provider cannot write into a chain another provider owns, even for a
// workload it does hold.
func TestSubmitProviderSignedRefusesAnotherProvidersAttestationChain(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := attestedEntry(t, signer, "provider-b:"+workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey())
	var rejected *eventlog.ErrRejected
	if !errors.As(err, &rejected) || !errors.Is(rejected.Reason, eventlog.ErrNotSubjectOwner) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrRejected(ErrNotSubjectOwner)", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 0 {
		t.Fatalf("event_log rows = %d after a refused attestation, want 0", n)
	}
}

// A byte-identical resubmission at a taken sequence answers success, so an
// Agent whose answer was lost can send the same entry again and be done.
func TestSubmitProviderSignedAcceptsTheSameEntryAgain(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := providerEntry(t, signer, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	for attempt := 1; attempt <= 2; attempt++ {
		if err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey()); err != nil {
			t.Fatalf("attempt %d: SubmitProviderSigned() = %v, want nil", attempt, err)
		}
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 1 {
		t.Fatalf("event_log rows = %d, want 1", n)
	}
}

// A different entry at a taken sequence is refused and recorded, and the stored
// entry is unchanged. This is the equivocation case (EA1, EA2).
func TestSubmitProviderSignedRefusesADifferentEntryAtATakenSequence(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	running := providerEntry(t, signer, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	if err := repository.SubmitProviderSigned(ctx, "provider-a", running, signer.PublicKey()); err != nil {
		t.Fatalf("first entry: %v", err)
	}
	stopped := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), 1, eventlog.ZeroHash, "STOPPED", []byte(`{"state":"STOPPED"}`), &eventlog.ChainAnchor{LeaseID: 7})
	err := repository.SubmitProviderSigned(ctx, "provider-a", stopped, signer.PublicKey())
	var rejected *eventlog.ErrRejected
	if !errors.As(err, &rejected) || !errors.Is(rejected.Reason, eventlog.ErrSequenceTaken) {
		t.Fatalf("SubmitProviderSigned() = %v, want a rejection for a taken sequence", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 1 {
		t.Fatalf("event_log rows = %d, want the one stored entry", n)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log_rejections`); n < 1 {
		t.Fatalf("event_log_rejections = %d, want the refusal recorded", n)
	}
}

// ER1: an identical resend is answered as a success before the anchor is read.
// The anchor's block may be pruned by then, so the check must not depend on it.
func TestSubmitProviderSignedAnswersAnIdenticalResendWithoutReadingTheAnchor(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := providerEntry(t, signer, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	if err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey()); err != nil {
		t.Fatalf("first submit: %v", err)
	}
	// The anchor can no longer be read (its block is pruned).
	repository.SetChainAnchorChecker(anchorStub{err: errors.New("block pruned")})
	if err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey()); err != nil {
		t.Fatalf("identical resend with an unreadable anchor = %v, want nil", err)
	}
}

// ER2: a sequence held by a different entry has its own code, so an Agent can
// tell it apart from an ordinary refusal.
func TestSubmitProviderEventTakenSequenceHasItsOwnCode(t *testing.T) {
	if !errors.Is(&eventlog.ErrRejected{Reason: eventlog.ErrSequenceTaken}, eventlog.ErrSequenceTaken) {
		t.Fatal("a taken-sequence rejection must unwrap to ErrSequenceTaken")
	}
}

// HR1: the subject prefix is compared as the whole provider id. An id with a
// colon in it cannot be read as another provider's prefix.
func TestSubmitProviderSignedComparesTheWholeProviderID(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider:a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := providerEntry(t, signer, workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	if err := repository.SubmitProviderSigned(ctx, "provider", entry, signer.PublicKey()); err == nil {
		t.Fatal("provider \"provider\" wrote a chain named for \"provider:a\"; want refusal")
	}
	if err := repository.SubmitProviderSigned(ctx, "provider:a", entry, signer.PublicKey()); err != nil {
		t.Fatalf("the owner with a colon in its id = %v, want nil", err)
	}
}

type unreachableAnchors struct{}

func (unreachableAnchors) LeaseExistsAtBlock(uint64, [32]byte) (bool, error) {
	return false, errors.New("node unreachable")
}

// An anchor that cannot be read fails closed, after the sequence lookup.
func TestSubmitProviderSignedFailsClosedWhenAnchorCheckErrors(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(unreachableAnchors{})
	entry := eventlog.Entry{
		SubjectType: eventlog.SubjectWorkloadLifecycle,
		SubjectID:   []byte("11111111-1111-1111-1111-111111111111"),
		Sequence:    2,
		ChainAnchor: &eventlog.ChainAnchor{LeaseID: 7},
	}
	err := repository.SubmitProviderSigned(ctx, "provider-a", entry, [32]byte{})
	if !errors.Is(err, eventlog.ErrAnchorCheckUnavailable) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrAnchorCheckUnavailable", err)
	}
}
