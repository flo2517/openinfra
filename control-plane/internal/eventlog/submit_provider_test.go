package eventlog_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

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
	return attestedEntry(t, signer, "provider-a:"+subjectID, anchor)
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

	entry := attestedEntry(t, intruder, "provider-b:"+workloadID, &eventlog.ChainAnchor{LeaseID: 7})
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
	stopped := eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte("provider-a:"+workloadID), 1, eventlog.ZeroHash, "STOPPED", []byte(`{"state":"STOPPED"}`), &eventlog.ChainAnchor{LeaseID: 7})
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

	entry := attestedEntry(t, signer, "provider:a:"+workloadID, &eventlog.ChainAnchor{LeaseID: 7})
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
		SubjectType: eventlog.SubjectProviderAttested,
		SubjectID:   []byte("provider-a:11111111-1111-1111-1111-111111111111"),
		Sequence:    2,
		ChainAnchor: &eventlog.ChainAnchor{LeaseID: 7},
	}
	err := repository.SubmitProviderSigned(ctx, "provider-a", entry, [32]byte{})
	if !errors.Is(err, eventlog.ErrAnchorCheckUnavailable) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrAnchorCheckUnavailable", err)
	}
}

// leaseProviderStub answers who holds a lease on chain with a fixed result.
type leaseProviderStub struct {
	account [32]byte
	found   bool
	err     error
	calls   *int
}

func (l leaseProviderStub) LeaseProviderAtBlock(uint64, [32]byte) ([32]byte, bool, error) {
	if l.calls != nil {
		*l.calls++
	}
	return l.account, l.found, l.err
}

func accountID(key [32]byte) string {
	digest := sha256.Sum256(key[:])
	return hex.EncodeToString(digest[:])
}

// A tenant that schedules on chain directly leaves no workloads row here, so
// the lease the entry anchors to decides which provider holds it (ADR-039
// Amendment 4). RUNNING and STOPPED are both stored, in order.
func TestSubmitProviderSignedAcceptsATenantScheduledLease(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	providerID := accountID(signer.PublicKey())
	subject := providerID + ":" + uuid.NewString()
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})
	repository.SetLeaseProviderReader(leaseProviderStub{account: signer.PublicKey(), found: true})

	running := attestedEntry(t, signer, subject, &eventlog.ChainAnchor{LeaseID: 7})
	stopped := eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte(subject), 2, running.EventID, "STOPPED", []byte(`{"state":"STOPPED"}`), &eventlog.ChainAnchor{LeaseID: 7})
	for _, entry := range []eventlog.Entry{running, stopped} {
		if err := repository.SubmitProviderSigned(ctx, providerID, entry, signer.PublicKey()); err != nil {
			t.Fatalf("SubmitProviderSigned(%s) = %v, want nil", entry.EventType, err)
		}
	}
	entries, err := repository.ExportSubject(ctx, eventlog.SubjectProviderAttested, []byte(subject), 0, 0)
	if err != nil || len(entries) != 2 || entries[0].EventType != "RUNNING" || entries[1].EventType != "STOPPED" {
		t.Fatalf("ExportSubject() = %d entries, %v; want RUNNING then STOPPED", len(entries), err)
	}
}

// The Agent files an abandoned lease's STOPPED entry under the scheduling record's commitment, the
// only name it has for it (ADR-039 Amendment 6).
func TestSubmitProviderSignedAcceptsAnAbandonedLeasesEntry(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	providerID := accountID(signer.PublicKey())
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})
	repository.SetLeaseProviderReader(leaseProviderStub{account: signer.PublicKey(), found: true})
	commitment := "0x" + strings.Repeat("ab", 32)
	for _, test := range []struct {
		workload, event string
		stored          bool
	}{
		{commitment, "RUNNING", false},
		{"0x" + strings.Repeat("AB", 32), "STOPPED", false},
		{commitment[:64], "STOPPED", false},
		{commitment[2:], "STOPPED", false},
		{commitment, "STOPPED", true},
	} {
		entry := eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte(providerID+":"+test.workload), 1, eventlog.ZeroHash,
			test.event, []byte(`{"layout":2,"state":"STOPPED","stop_reason":"ABANDONED"}`), &eventlog.ChainAnchor{LeaseID: 7})
		err := repository.SubmitProviderSigned(ctx, providerID, entry, signer.PublicKey())
		if test.stored && err != nil || !test.stored && !errors.Is(err, eventlog.ErrNotSubjectOwner) {
			t.Fatalf("%s %s: SubmitProviderSigned() = %v, stored must be %v", test.workload, test.event, err, test.stored)
		}
	}
}

// A refusal found inside the transaction needs no second connection: with one connection in the whole
// pool, it is still answered and recorded.
func TestSubmitProviderSignedNeedsOneConnection(t *testing.T) {
	ctx, wide := newEventLogTestPool(t)
	config := wide.Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})
	limited, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	gap := eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte("provider-a:"+workloadID), 5, eventlog.ZeroHash, "RUNNING", nil, &eventlog.ChainAnchor{LeaseID: 7})
	var rejected *eventlog.ErrRejected
	if err := repository.SubmitProviderSigned(limited, "provider-a", gap, signer.PublicKey()); !errors.As(err, &rejected) {
		t.Fatalf("SubmitProviderSigned() = %v, want a refusal", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log_rejections WHERE detail = 'expected 1, got 5'`); n != 1 {
		t.Fatalf("event_log_rejections rows = %d, want 1", n)
	}
}

func TestSubmitProviderSignedRefusesAnUnrecordedWorkloadWithoutTheLease(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	other := newTestSigner(t)
	providerID := accountID(signer.PublicKey())
	holds := leaseProviderStub{account: signer.PublicKey(), found: true}
	anchor := &eventlog.ChainAnchor{LeaseID: 7}
	attested := func(workload string, anchor *eventlog.ChainAnchor) eventlog.Entry {
		return attestedEntry(t, signer, providerID+":"+workload, anchor)
	}
	id := uuid.NewString()
	for name, test := range map[string]struct {
		reader eventlog.LeaseProviderReader
		entry  eventlog.Entry
	}{
		"no reader configured":         {nil, attested(id, anchor)},
		"lease held by another":        {leaseProviderStub{account: other.PublicKey(), found: true}, attested(id, anchor)},
		"lease absent at the anchor":   {leaseProviderStub{account: signer.PublicKey()}, attested(id, anchor)},
		"no anchor":                    {holds, attested(id, nil)},
		"workload id is not a UUID":    {holds, attested("not-a-uuid", anchor)},
		"workload id is not canonical": {holds, attested("{"+id+"}", anchor)},
	} {
		t.Run(name, func(t *testing.T) {
			repository := eventlog.NewPostgresRepository(pool)
			repository.SetChainAnchorChecker(anchorStub{anchored: true})
			if test.reader != nil {
				repository.SetLeaseProviderReader(test.reader)
			}
			err := repository.SubmitProviderSigned(ctx, providerID, test.entry, signer.PublicKey())
			if !errors.Is(err, eventlog.ErrNotSubjectOwner) {
				t.Fatalf("SubmitProviderSigned() = %v, want ErrNotSubjectOwner", err)
			}
		})
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 0 {
		t.Fatalf("event_log rows = %d, want 0", n)
	}
}

// The workload's lifecycle chain is the Control Plane's: not even the provider
// that holds the workload can append to it.
func TestSubmitProviderSignedRefusesTheWorkloadLifecycleChain(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", signer)
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})

	entry := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), 1, eventlog.ZeroHash, "RUNNING", nil, &eventlog.ChainAnchor{LeaseID: 7})
	err := repository.SubmitProviderSigned(ctx, "provider-a", entry, signer.PublicKey())
	if !errors.Is(err, eventlog.ErrSubjectTypeNotProviderSignable) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrSubjectTypeNotProviderSignable", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log`); n != 0 {
		t.Fatalf("event_log rows = %d, want 0", n)
	}
}

// The chain never overrides this Control Plane's own record of the workload.
func TestSubmitProviderSignedKeepsTheRecordedHolder(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	owner := newTestSigner(t)
	workloadID := seedProviderWorkload(t, ctx, pool, "provider-a", owner)
	signer := newTestSigner(t)
	providerID := accountID(signer.PublicKey())
	calls := 0
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})
	repository.SetLeaseProviderReader(leaseProviderStub{account: signer.PublicKey(), found: true, calls: &calls})
	entry := attestedEntry(t, signer, providerID+":"+workloadID, &eventlog.ChainAnchor{LeaseID: 7})
	if err := repository.SubmitProviderSigned(ctx, providerID, entry, signer.PublicKey()); !errors.Is(err, eventlog.ErrNotSubjectOwner) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrNotSubjectOwner", err)
	}
	if calls != 0 {
		t.Fatalf("the chain was read %d times for a recorded workload, want 0", calls)
	}
}

// A chain that cannot answer is an outage, not a refusal: nothing is recorded.
func TestSubmitProviderSignedLeaseHolderUnreadableIsNotARefusal(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	signer := newTestSigner(t)
	providerID := accountID(signer.PublicKey())
	repository := eventlog.NewPostgresRepository(pool)
	repository.SetChainAnchorChecker(anchorStub{anchored: true})
	repository.SetLeaseProviderReader(leaseProviderStub{err: errors.New("node unreachable")})
	entry := attestedEntry(t, signer, providerID+":"+uuid.NewString(), &eventlog.ChainAnchor{LeaseID: 7})
	if err := repository.SubmitProviderSigned(ctx, providerID, entry, signer.PublicKey()); !errors.Is(err, eventlog.ErrAnchorCheckUnavailable) {
		t.Fatalf("SubmitProviderSigned() = %v, want ErrAnchorCheckUnavailable", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*) FROM event_log_rejections`); n != 0 {
		t.Fatalf("event_log_rejections = %d, want 0", n)
	}
}
