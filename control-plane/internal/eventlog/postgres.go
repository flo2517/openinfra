package eventlog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrConflict is returned when an append loses a race for the next
// sequence value -- migration 000024's UNIQUE(subject_type, subject_id,
// sequence) constraint firing (23505), the defense-in-depth backstop
// behind the "the guarded workloads UPDATE this append follows inside the
// same transaction already established single-writer-per-subject" design
// (see PostgresRepository.AppendControlPlaneSigned's doc comment).
var ErrConflict = errors.New("eventlog: append lost a race for the next sequence")

// ErrSequenceTaken is returned when a provider-signed entry names a sequence
// that already holds a different entry. Only a byte-identical resubmission
// is accepted at a taken sequence (EA2 in #664's review): it answers success,
// so a lost answer heals. Anything else at a taken sequence is refused here,
// and the refusal is recorded as a rejection row, which is the count.
var ErrSequenceTaken = errors.New("eventlog: this sequence already holds a different entry")

// ErrRejected wraps the reason AppendProviderSigned quarantined an entry
// into event_log_rejections instead of accepting it.
type ErrRejected struct {
	Reason error
	// detail goes to the rejection's row only, never to the provider.
	detail string
}

func (e *ErrRejected) Error() string { return "eventlog: rejected: " + e.Reason.Error() }
func (e *ErrRejected) Unwrap() error { return e.Reason }

// PostgresRepository implements this package's storage against migration
// 000024's event_log/event_log_rejections/event_log_witness_acks tables --
// the identical operational shape internal/metering.PostgresRepository
// already has against metering_evidence.
type PostgresRepository struct {
	pool    *pgxpool.Pool
	anchors ChainAnchorChecker
	// leaseProviders answers who holds a lease on chain. See
	// SetLeaseProviderReader.
	leaseProviders LeaseProviderReader
	// controlPlaneKey is the Control Plane's own event-signing key. ADR-039 §8
	// requires a witness beyond the Control Plane itself before pruning, so acks
	// from this key never count. Until it is set, acks and pruning fail closed.
	controlPlaneKey    [32]byte
	hasControlPlaneKey bool
	// refusals counts the rejection rows each provider caused in the present window.
	refusals refusalBudget
}

// maxRefusalRows is how many rejection rows one provider can add per refusalWindow. A provider chooses
// what it sends, so without a limit it chooses the size of the table too. What comes after is still
// refused, and logged once per window.
const (
	maxRefusalRows = 1000
	refusalWindow  = 24 * time.Hour
)

type refusalBudget struct {
	mu    sync.Mutex
	since time.Time
	rows  map[string]int
}

// take counts one row for providerID. It reports whether the row may be written, and whether it is the
// first one that may not.
func (b *refusalBudget) take(providerID string, now time.Time) (allowed, first bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rows == nil || now.Sub(b.since) >= refusalWindow {
		b.since, b.rows = now, make(map[string]int)
	}
	b.rows[providerID]++
	return b.rows[providerID] <= maxRefusalRows, b.rows[providerID] == maxRefusalRows+1
}

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

// ErrControlPlaneKeyUnset is returned by RecordWitnessAck and Prune until
// SetControlPlaneKey has been called: the §8 independence check cannot be
// evaluated without the Control Plane's key.
var ErrControlPlaneKeyUnset = errors.New("eventlog: the Control Plane's event key is not set")

// ErrControlPlaneWitness is returned when an ack names the Control Plane's own
// key. Such an ack is not an independent witness under ADR-039 §8.
var ErrControlPlaneWitness = errors.New("eventlog: a witness ack from the Control Plane's own key does not count toward pruning")

// SetControlPlaneKey records the Control Plane's own event-signing key (the
// same key it signs SNAPSHOT and other events with).
func (r *PostgresRepository) SetControlPlaneKey(key [32]byte) {
	r.controlPlaneKey = key
	r.hasControlPlaneKey = true
}

// SetChainAnchorChecker enables the ADR-039 §5 anchor check that
// SubmitProviderSigned runs on any entry carrying a chain anchor. Until it is
// set, such an entry fails with ErrAnchorCheckUnavailable rather than being
// stored unverified.
func (r *PostgresRepository) SetChainAnchorChecker(checker ChainAnchorChecker) {
	r.anchors = checker
}

// LeaseProviderReader reads the provider account of a lease at a finalized
// block. found is false when the block is not finalized and canonical, or when
// the lease is absent there. An error means the chain could not answer.
type LeaseProviderReader interface {
	LeaseProviderAtBlock(leaseID uint64, blockHash [32]byte) (provider [32]byte, found bool, err error)
}

// SetLeaseProviderReader lets SubmitProviderSigned accept PROVIDER_ATTESTED
// entries for a workload this Control Plane never recorded: a tenant scheduled
// it on chain directly (ADR-039 Amendment 4). Until it is set, such an entry is
// refused with ErrNotSubjectOwner.
func (r *PostgresRepository) SetLeaseProviderReader(reader LeaseProviderReader) {
	r.leaseProviders = reader
}

// ErrAnchorCheckUnavailable means an anchored entry arrived but no anchor
// checker is configured, or the checker could not answer. Nothing is stored.
var ErrAnchorCheckUnavailable = errors.New("eventlog: chain anchor cannot be verified right now")

// ErrAnchorNotFinalized is the rejection reason SubmitProviderSigned records
// when the entry's lease is not a finalized canonical fact at its anchor.
var ErrAnchorNotFinalized = errors.New("eventlog: chain anchor is not a finalized lease on the canonical chain")

// head returns the current sequence/event_id for (subjectType,
// subjectID) within tx -- (0, ZeroHash) for a subject with no events yet,
// which is exactly the state AppendControlPlaneSigned needs to build
// sequence=1's entry (prev_event_hash all-zero, per ADR-039 §2).
//
// Deliberately not FOR UPDATE: this method must only ever be called from
// within a transaction that has *already* executed the caller's own
// guarded state-transition write (e.g. workloadapi's `UPDATE workloads
// SET state=... WHERE ... AND version=$n AND worker_id=$m AND
// worker_lease_until>now()`, RowsAffected checked == 1) for the identical
// subject -- ADR-039 §1's load-bearing fact that every write this system
// does is already single-writer-per-subject by construction. A second,
// concurrent transaction attempting the same subject's guarded update
// will have already failed its own RowsAffected check and rolled back
// before it ever reaches this method, so there is nothing else that could
// be racing head() by the time it runs. The UNIQUE constraint (surfaced
// as ErrConflict below) is defense in depth for exactly the case where
// that invariant is ever violated by a future caller, not the primary
// mechanism.
func (r *PostgresRepository) head(ctx context.Context, tx pgx.Tx, subjectType SubjectType, subjectID []byte) (uint64, [32]byte, error) {
	var sequence int64
	var eventID []byte
	err := tx.QueryRow(ctx, `SELECT sequence, event_id FROM event_log WHERE subject_type=$1 AND subject_id=$2 ORDER BY sequence DESC LIMIT 1`, string(subjectType), subjectID).Scan(&sequence, &eventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ZeroHash, nil
	}
	if err != nil {
		return 0, ZeroHash, err
	}
	var prev [32]byte
	copy(prev[:], eventID)
	return uint64(sequence), prev, nil
}

// AppendControlPlaneSigned computes the next (sequence, prev_event_hash)
// for (subjectType, subjectID) from within tx, builds and signs the
// resulting Entry with signer, and inserts it -- all in the caller's own
// transaction, per ADR-039 §11's "in the same Postgres transaction" dual-
// write requirement. Callers (workloadapi.PostgresRepository's Mark*
// methods) must call this only *after* their own guarded workloads UPDATE
// has already succeeded (RowsAffected == 1) inside the same tx -- see
// head's doc comment for why that ordering, not a lock taken here, is
// what makes this race-free.
func (r *PostgresRepository) AppendControlPlaneSigned(ctx context.Context, tx pgx.Tx, signer Signer, subjectType SubjectType, subjectID []byte, eventType string, payload []byte, anchor *ChainAnchor) (Entry, error) {
	sequence, prevHash, err := r.head(ctx, tx, subjectType, subjectID)
	if err != nil {
		return Entry{}, fmt.Errorf("eventlog: read head: %w", err)
	}
	entry := Sign(signer, subjectType, subjectID, sequence+1, prevHash, eventType, payload, anchor)
	if err := insert(ctx, tx, entry); err != nil {
		if isUniqueViolation(err) {
			return Entry{}, ErrConflict
		}
		return Entry{}, err
	}
	return entry, nil
}

// AppendProviderSigned inserts entry, which must already be fully signed
// by its own claimed signer (e.g. a Provider Agent's agent-core identity
// key, per ADR-039 §3) -- this method never signs anything itself. Before
// insert it independently verifies: the entry's own self-consistency
// (VerifyEntry: event_id matches its recomputed hash, signature verifies
// against signer_public_key), that signerPublicKey matches the caller's
// independently-known expected signer (e.g. the on-chain
// pallet-provider-registry public key for the provider that claims to own
// this subject -- checked by the caller, passed in here as
// expectedSigner, never trusted from the entry alone), and hash-chain
// continuity against the current head. Any failure is quarantined into
// event_log_rejections (never silently dropped, ADR-039 §6) and returned
// as *ErrRejected.
func (r *PostgresRepository) AppendProviderSigned(ctx context.Context, tx pgx.Tx, entry Entry, expectedSigner [32]byte) error {
	err := r.appendProviderSigned(ctx, tx, entry, expectedSigner)
	var rejected *ErrRejected
	if errors.As(err, &rejected) {
		// Recorded via r.pool, deliberately NOT via tx: a caller returning an
		// *ErrRejected from this method is expected to roll tx back (nothing
		// else in it should commit either), and a rejection recorded inside a
		// transaction that then gets rolled back would vanish along with it
		// -- silently defeating ADR-039 §6's "quarantine, never silently
		// drop" guarantee for exactly the cases that guarantee exists for.
		r.quarantine(ctx, entry, rejected)
	}
	return err
}

// quarantine records a refused entry on the pool. A caller that serves several requests at once ends its
// own transaction first: each one waiting for a second connection while it holds one can use up the pool.
func (r *PostgresRepository) quarantine(ctx context.Context, entry Entry, rejected *ErrRejected) {
	if err := r.RecordRejection(ctx, Rejection{SubjectType: entry.SubjectType, SubjectID: entry.SubjectID, Sequence: &entry.Sequence, EventID: &entry.EventID, Reason: rejected.Reason.Error(), Detail: rejected.detail}); err != nil {
		// ADR-039 §6's "quarantine, never silently drop" extends to the
		// quarantine write itself: if the rejection row cannot be
		// recorded (degraded database), the rejection still reaches
		// the caller, but the loss of its audit trail must not be
		// silent -- log it loudly.
		slog.Error("eventlog: failed to record a rejection in event_log_rejections; the audit trail for this rejected entry is lost",
			"subject_type", string(entry.SubjectType),
			"sequence", entry.Sequence,
			"reason", rejected.Reason.Error(),
			"error", err)
	}
}

// appendProviderSigned is AppendProviderSigned without the record of a refusal. It uses no connection but tx.
func (r *PostgresRepository) appendProviderSigned(ctx context.Context, tx pgx.Tx, entry Entry, expectedSigner [32]byte) error {
	reject := func(reason error, detail string) error {
		return &ErrRejected{Reason: reason, detail: detail}
	}
	if entry.SignerPublicKey != expectedSigner {
		return reject(errors.New("signer_public_key does not match the expected signer for this subject"), "")
	}
	if err := VerifyEntry(entry); err != nil {
		return reject(err, "")
	}
	// ADR-050 stage 1: a provider-signed entry's composite signature cannot be
	// checked here (this method knows only the expected Ed25519 signer, not a
	// registered composite key), and an unverified signature must never be
	// stored as if it were. It is dropped; the Ed25519 signature is what was
	// verified. Composite provider-signed events are a later slice.
	entry.CompositeSignature = nil
	sequence, prevHash, err := r.head(ctx, tx, entry.SubjectType, entry.SubjectID)
	if err != nil {
		return fmt.Errorf("eventlog: read head: %w", err)
	}
	if entry.Sequence >= 1 && entry.Sequence <= sequence {
		// A taken sequence. The same entry again, byte for byte, is success:
		// the first answer was lost and the Agent is resending it. A different
		// entry at this sequence is an equivocation attempt and is refused.
		stored, found, err := entryAtSequence(ctx, tx, entry.SubjectType, entry.SubjectID, entry.Sequence)
		if err != nil {
			return fmt.Errorf("eventlog: load the entry at a taken sequence: %w", err)
		}
		if found && sameStoredEntry(stored, entry) {
			return nil
		}
		return reject(ErrSequenceTaken, fmt.Sprintf("sequence %d is taken", entry.Sequence))
	}
	if entry.Sequence != sequence+1 {
		return reject(errors.New("sequence is not the next expected value for this subject"), fmt.Sprintf("expected %d, got %d", sequence+1, entry.Sequence))
	}
	if entry.PrevEventHash != prevHash {
		return reject(ErrHashChainBreak, "")
	}
	if err := insert(ctx, tx, entry); err != nil {
		if isUniqueViolation(err) {
			return reject(ErrConflict, "")
		}
		return err
	}
	return nil
}

func insert(ctx context.Context, tx pgx.Tx, entry Entry) error {
	var anchorLeaseID any
	var anchorBlockHash any
	if entry.ChainAnchor != nil {
		anchorLeaseID = int64(entry.ChainAnchor.LeaseID)
		anchorBlockHash = entry.ChainAnchor.BlockHash[:]
	}
	// event_log.payload is NOT NULL (migration 000024): an event with no
	// meaningful payload (e.g. "SCHEDULING") still has a real, empty
	// payload, not an absent one -- pgx otherwise binds a nil []byte as
	// SQL NULL, which the column rejects. sha256(nil) == sha256([]byte{})
	// in Go, so this never changes payload_hash/event_id/signature,
	// computed by Sign/VerifyEntry before this function is ever reached.
	payload := entry.Payload
	if payload == nil {
		payload = []byte{}
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO event_log (
			event_id, subject_type, subject_id, sequence, prev_event_hash, event_type,
			payload, payload_hash, chain_anchor_lease_id, chain_anchor_block_hash,
			signer_public_key, signature, composite_signature
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		entry.EventID[:], string(entry.SubjectType), entry.SubjectID, int64(entry.Sequence), entry.PrevEventHash[:], entry.EventType,
		payload, entry.PayloadHash[:], anchorLeaseID, anchorBlockHash,
		entry.SignerPublicKey[:], entry.Signature[:], nilIfEmpty(entry.CompositeSignature),
	)
	return err
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Rejection mirrors internal/metering.Rejection's shape for
// event_log_rejections -- see RecordRejection.
type Rejection struct {
	SubjectType SubjectType
	SubjectID   []byte
	Sequence    *uint64
	EventID     *[32]byte
	Reason      string
	Detail      string
}

// RecordRejection records rejection via r.pool directly (autocommit, its
// own implicit transaction) -- never via a caller-supplied tx, so a
// rejection this method records always survives independent of whatever
// the caller's own transaction (e.g. a doomed AppendProviderSigned
// attempt) ends up doing. Used both by AppendProviderSigned's internal
// `reject` closure and by any external caller reporting a rejection
// discovered outside this package entirely (e.g. a witness's own
// VerifyChain failure being reported back).
func (r *PostgresRepository) RecordRejection(ctx context.Context, rejection Rejection) error {
	return recordRejection(ctx, r.pool, rejection)
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func recordRejection(ctx context.Context, exec execer, rejection Rejection) error {
	var sequence any
	if rejection.Sequence != nil {
		sequence = int64(*rejection.Sequence)
	}
	var eventID any
	if rejection.EventID != nil {
		eventID = rejection.EventID[:]
	}
	var subjectID any
	if rejection.SubjectID != nil {
		subjectID = rejection.SubjectID
	}
	// An identical refusal sent again (a parked Agent retries on a slow clock)
	// is recorded once: the row is skipped when one with the same subject,
	// sequence, event and reason already exists.
	_, err := exec.Exec(ctx, `
		INSERT INTO event_log_rejections (rejection_id, subject_type, subject_id, sequence, event_id, reason, detail)
		SELECT $1,$2,$3,$4,$5,$6,$7
		WHERE NOT EXISTS (
			SELECT 1 FROM event_log_rejections
			WHERE subject_type IS NOT DISTINCT FROM $2
			  AND subject_id IS NOT DISTINCT FROM $3
			  AND sequence IS NOT DISTINCT FROM $4
			  AND event_id IS NOT DISTINCT FROM $5
			  AND reason = $6)`,
		uuid.NewString(), string(rejection.SubjectType), subjectID, sequence, eventID, rejection.Reason, nullIfEmpty(rejection.Detail),
	)
	return err
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ExportSubject returns subjectID's full event history for subjectType,
// strictly ordered by sequence, starting after sinceSequence (0 for a
// brand-new witness starting from genesis) -- the read side of ADR-039
// §10's SubscribeEvents(subject_type, since_sequence). limit bounds a
// single call's page size; callers needing a subject's whole history page
// through by passing the last-seen sequence back in as sinceSequence.
func (r *PostgresRepository) ExportSubject(ctx context.Context, subjectType SubjectType, subjectID []byte, sinceSequence uint64, limit int) ([]Entry, error) {
	return exportSubject(ctx, r.pool, subjectType, subjectID, sinceSequence, limit)
}

// rowsQuerier is the pool or a transaction.
type rowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func exportSubject(ctx context.Context, q rowsQuerier, subjectType SubjectType, subjectID []byte, sinceSequence uint64, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	rows, err := q.Query(ctx, `
		SELECT event_id, subject_id, sequence, prev_event_hash, event_type, payload, payload_hash,
		       chain_anchor_lease_id, chain_anchor_block_hash, signer_public_key, signature, composite_signature, recorded_at
		FROM event_log
		WHERE subject_type=$1 AND subject_id=$2 AND sequence > $3
		ORDER BY sequence ASC
		LIMIT $4`,
		string(subjectType), subjectID, int64(sinceSequence), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []Entry
	for rows.Next() {
		entry, err := scanEntry(rows, subjectType)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// LatestEntry returns the stored entry with the highest sequence of one
// subject, if the subject has any entries.
func (r *PostgresRepository) LatestEntry(ctx context.Context, subjectType SubjectType, subjectID []byte) (Entry, bool, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT event_id, subject_id, sequence, prev_event_hash, event_type, payload, payload_hash,
		       chain_anchor_lease_id, chain_anchor_block_hash, signer_public_key, signature, composite_signature, recorded_at
		FROM event_log
		WHERE subject_type=$1 AND subject_id=$2
		ORDER BY sequence DESC
		LIMIT 1`,
		string(subjectType), subjectID,
	)
	if err != nil {
		return Entry{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return Entry{}, false, rows.Err()
	}
	entry, err := scanEntry(rows, subjectType)
	if err != nil {
		return Entry{}, false, err
	}
	return entry, true, rows.Err()
}

// ExportSince pages through every subject_id of subjectType whose
// sequence=1 event was recorded after sinceRecordedAt, for a witness
// discovering subjects it has not seen before -- ExportSubject alone
// requires already knowing which subject_id to ask for.
func (r *PostgresRepository) ExportSince(ctx context.Context, subjectType SubjectType, sinceRecordedAt time.Time, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	rows, err := r.pool.Query(ctx, `
		SELECT event_id, subject_id, sequence, prev_event_hash, event_type, payload, payload_hash,
		       chain_anchor_lease_id, chain_anchor_block_hash, signer_public_key, signature, composite_signature, recorded_at
		FROM event_log
		WHERE subject_type=$1 AND recorded_at > $2
		ORDER BY recorded_at ASC
		LIMIT $3`,
		string(subjectType), sinceRecordedAt, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []Entry
	for rows.Next() {
		entry, err := scanEntry(rows, subjectType)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEntry(row rowScanner, subjectType SubjectType) (Entry, error) {
	var eventID, subjectID, prevHash, payload, payloadHash, signerPublicKey, signature, compositeSignature []byte
	var sequence int64
	var eventType string
	var anchorLeaseID *int64
	var anchorBlockHash []byte
	var recordedAt time.Time
	if err := row.Scan(&eventID, &subjectID, &sequence, &prevHash, &eventType, &payload, &payloadHash, &anchorLeaseID, &anchorBlockHash, &signerPublicKey, &signature, &compositeSignature, &recordedAt); err != nil {
		return Entry{}, err
	}
	entry := Entry{
		SubjectType: subjectType,
		SubjectID:   subjectID,
		Sequence:    uint64(sequence),
		EventType:   eventType,
		Payload:     payload,
		RecordedAt:  recordedAt,
	}
	copy(entry.EventID[:], eventID)
	copy(entry.PrevEventHash[:], prevHash)
	copy(entry.PayloadHash[:], payloadHash)
	copy(entry.SignerPublicKey[:], signerPublicKey)
	copy(entry.Signature[:], signature)
	entry.CompositeSignature = compositeSignature
	if anchorLeaseID != nil {
		anchor := &ChainAnchor{LeaseID: uint64(*anchorLeaseID)}
		copy(anchor.BlockHash[:], anchorBlockHash)
		entry.ChainAnchor = anchor
	}
	return entry, nil
}

// RecordWitnessAck records that witnessPublicKey claims to have
// independently verified eventID -- see migration 000024's
// event_log_witness_acks doc comment for what this claim is (and is not)
// evidence of. Idempotent: acking the same (event, witness) pair twice is
// a no-op, not an error.
func (r *PostgresRepository) RecordWitnessAck(ctx context.Context, eventID [32]byte, witnessPublicKey [32]byte) error {
	if !r.hasControlPlaneKey {
		return ErrControlPlaneKeyUnset
	}
	if witnessPublicKey == r.controlPlaneKey {
		return ErrControlPlaneWitness
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO event_log_witness_acks (event_id, witness_public_key)
		VALUES ($1,$2)
		ON CONFLICT (event_id, witness_public_key) DO NOTHING`,
		eventID[:], witnessPublicKey[:],
	)
	return err
}

// Prune implements ADR-039 §8: deletes raw event_log rows for
// (subjectType, subjectID) that are (a) strictly older than the most
// recent SNAPSHOT event for that subject, (b) that SNAPSHOT is older than
// retentionWindow, and (c) that SNAPSHOT has at least one row in
// event_log_witness_acks -- closing off "prune, then claim the pruned
// history said whatever is convenient" per §8's explicit requirement.
// event_log_rejections is never touched by this method (§8: "never pruned
// on the same schedule -- it is the audit trail of disagreement").
// Returns 0 rows deleted (not an error) whenever no eligible witnessed
// snapshot exists yet.
//
// Metering reads a workload's RUNNING entries to limit what it bills (ADR-078):
// pruning them lowers that limit for a workload that ran, failed and runs again.
func (r *PostgresRepository) Prune(ctx context.Context, subjectType SubjectType, subjectID []byte, retentionWindow time.Duration) (int64, error) {
	// Blocked in code until the external-witness ack path (EW1) exists, not
	// only in the ADR text.
	if subjectType == SubjectProviderAttested {
		return 0, ErrProviderChainPruneBlocked
	}
	if !r.hasControlPlaneKey {
		return 0, ErrControlPlaneKeyUnset
	}
	var snapshotSequence int64
	var snapshotEventID []byte
	err := r.pool.QueryRow(ctx, `
		SELECT event_log.sequence, event_log.event_id
		FROM event_log
		WHERE event_log.subject_type=$1 AND event_log.subject_id=$2 AND event_log.event_type='SNAPSHOT'
		  AND event_log.recorded_at <= now() - $3::interval
		  AND EXISTS (SELECT 1 FROM event_log_witness_acks
		              WHERE event_log_witness_acks.event_id = event_log.event_id
		                AND event_log_witness_acks.witness_public_key <> $4)
		ORDER BY event_log.sequence DESC
		LIMIT 1`,
		string(subjectType), subjectID, retentionWindow.String(), r.controlPlaneKey[:],
	).Scan(&snapshotSequence, &snapshotEventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// Acks on the pruned events go in the same transaction, because the ack
	// table references event_log. Only the snapshot's witnesses gate pruning,
	// so these rows no longer carry anything the rule depends on.
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		DELETE FROM event_log_witness_acks
		WHERE event_id IN (
			SELECT event_id FROM event_log
			WHERE subject_type=$1 AND subject_id=$2 AND sequence < $3)`,
		string(subjectType), subjectID, snapshotSequence,
	); err != nil {
		return 0, err
	}
	command, err := tx.Exec(ctx, `
		DELETE FROM event_log
		WHERE subject_type=$1 AND subject_id=$2 AND sequence < $3`,
		string(subjectType), subjectID, snapshotSequence,
	)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return command.RowsAffected(), nil
}

// nilIfEmpty stores an absent composite signature as SQL NULL.
func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// ErrNotSubjectOwner is the rejection reason SubmitProviderSigned records
// when a provider signs an entry for a subject it does not hold: another
// provider's chain, or a workload whose provider_id is not the submitting
// provider's.
var ErrNotSubjectOwner = errors.New("eventlog: provider does not hold this subject")

// ErrSubjectTypeNotProviderSignable is the rejection reason
// SubmitProviderSigned records for a subject class that providers may not
// append to. Only PROVIDER_ATTESTED is accepted from a provider (ADR-039
// Amendment 1): WORKLOAD_LIFECYCLE is the Control Plane's own chain, and
// LEASE_CORRELATION and METERING_EVIDENCE keep their own write paths.
var ErrSubjectTypeNotProviderSignable = errors.New("eventlog: this subject type does not accept provider-signed entries")

// SubmitProviderSigned is the Control Plane's ingest path for a Provider
// Agent's signed entry (ADR-039 §3, issue #339). Within one transaction
// it checks that the subject is a PROVIDER_ATTESTED chain of providerID, about
// a workload it holds, then delegates the signature, signer, and hash-chain checks
// to AppendProviderSigned. Rejections are quarantined in
// event_log_rejections and returned as *ErrRejected, and nothing is
// committed. The Control Plane never signs the entry itself. A replay of an
// already-stored entry is an idempotent success (ADR-039 §4).
func (r *PostgresRepository) SubmitProviderSigned(ctx context.Context, providerID string, entry Entry, expectedSigner [32]byte) error {
	reject := func(reason error) error {
		return r.refuse(ctx, providerID, entry, &ErrRejected{Reason: reason})
	}
	workloadID := string(entry.SubjectID)
	switch entry.SubjectType {
	case SubjectProviderAttested:
		// subject_id is "<provider_id>:<workload_id>". Only the submitting
		// provider may write its own chain, whatever workload it names.
		// Compare the whole provider id, so an id that itself contains ":"
		// cannot be read as another provider's prefix.
		prefix := providerID + ":"
		if !strings.HasPrefix(string(entry.SubjectID), prefix) {
			return reject(ErrNotSubjectOwner)
		}
		workloadID = string(entry.SubjectID[len(prefix):])
	default:
		return reject(ErrSubjectTypeNotProviderSignable)
	}
	if entry.SubjectType == SubjectProviderAttested && entry.EventType == providerSnapshotEventType {
		// ADR-039 Amendment 2: the snapshot must match the entries it names,
		// checked on receipt. A database error is not a rejection.
		payload, err := DecodeProviderSnapshotPayload(entry.Payload)
		if err != nil {
			return reject(err)
		}
		covered, found, err := entryAtSequence(ctx, r.pool, entry.SubjectType, entry.SubjectID, payload.CoveredSequence)
		if err != nil {
			return fmt.Errorf("eventlog: load the entry a snapshot covers: %w", err)
		}
		if !found {
			return reject(fmt.Errorf("%w: sequence %d is not in the log", ErrSnapshotCheck, payload.CoveredSequence))
		}
		anchored, found, err := entryAtSequence(ctx, r.pool, entry.SubjectType, entry.SubjectID, payload.AnchorSequence)
		if err != nil {
			return fmt.Errorf("eventlog: load the anchor entry of a snapshot: %w", err)
		}
		if !found {
			return reject(fmt.Errorf("%w: anchor sequence %d is not in the log", ErrSnapshotCheck, payload.AnchorSequence))
		}
		if err := CheckProviderSnapshot(entry, payload, covered, anchored); err != nil {
			return reject(err)
		}
	}
	// ER1: an identical resend of an entry already stored is a success, and
	// it is answered before the anchor is read. The anchor's block may have
	// been pruned by now, and the stored entry is already proof of it.
	if entry.ChainAnchor != nil && r.anchors == nil {
		return ErrAnchorCheckUnavailable
	}
	if stored, found, err := entryAtSequence(ctx, r.pool, entry.SubjectType, entry.SubjectID, entry.Sequence); err != nil {
		return fmt.Errorf("eventlog: load the entry at the sequence: %w", err)
	} else if found && sameStoredEntry(stored, entry) {
		return nil
	}
	if entry.ChainAnchor != nil {
		anchored, err := r.anchors.LeaseExistsAtBlock(entry.ChainAnchor.LeaseID, entry.ChainAnchor.BlockHash)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrAnchorCheckUnavailable, err)
		}
		if !anchored {
			return reject(ErrAnchorNotFinalized)
		}
	}
	// The chain is read before the transaction opens, so a slow node never
	// holds a database connection inside one.
	recorded, owned, err := workloadHolder(ctx, r.pool, workloadID, providerID)
	if err != nil {
		return err
	}
	heldOnChain := false
	if !recorded {
		if heldOnChain, err = r.holdsLeaseOnChain(providerID, workloadID, entry); err != nil {
			return err
		}
	}
	if !owned && !heldOnChain {
		return reject(ErrNotSubjectOwner)
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("eventlog: begin provider-signed append: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Read again inside the transaction: this Control Plane's own record, when
	// there is one, always decides over the chain reading above.
	if recorded, owned, err = workloadHolder(ctx, tx, workloadID, providerID); err != nil {
		return err
	}
	if !owned && (recorded || !heldOnChain) {
		_ = tx.Rollback(ctx)
		return reject(ErrNotSubjectOwner)
	}
	if err := r.appendProviderSigned(ctx, tx, entry, expectedSigner); err != nil {
		// The connection goes back before the refusal takes one.
		_ = tx.Rollback(ctx)
		var rejected *ErrRejected
		if errors.As(err, &rejected) {
			return r.refuse(ctx, providerID, entry, rejected)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("eventlog: commit provider-signed append: %w", err)
	}
	return nil
}

// refuse records a provider's refused entry, within that provider's budget, and returns the refusal.
func (r *PostgresRepository) refuse(ctx context.Context, providerID string, entry Entry, rejected *ErrRejected) error {
	allowed, first := r.refusals.take(providerID, time.Now())
	if allowed {
		r.quarantine(ctx, entry, rejected)
	} else if first {
		slog.Error("eventlog: this provider's refused entries are no longer recorded today; they are still refused",
			"provider_id", providerID, "recorded", maxRefusalRows, "reason", rejected.Reason.Error())
	}
	return rejected
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// workloadHolder reports whether this Control Plane has a record of the
// workload, and whether that record names providerID as its holder.
func workloadHolder(ctx context.Context, q rowQuerier, workloadID, providerID string) (recorded, owned bool, err error) {
	err = q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM workloads WHERE workload_id::text = $1),
		       EXISTS (SELECT 1 FROM workloads WHERE workload_id::text = $1 AND provider_id = $2)`,
		workloadID, providerID).Scan(&recorded, &owned)
	if err != nil {
		return false, false, fmt.Errorf("eventlog: check subject ownership: %w", err)
	}
	return recorded, owned, nil
}

// holdsLeaseOnChain is the ownership rule for a workload with no record here
// (ADR-039 Amendment 4): the entry is PROVIDER_ATTESTED, its workload id is a
// canonical UUID (or, for an abandoned lease, a commitment), and the lease it anchors to names, at the anchor block, the
// provider account that the submitting provider id is the SHA-256 of. The
// chain holds no workload id, so this proves that the provider holds the
// lease, not that the lease is for this workload: a reader compares the
// RUNNING entry's commitment with the lease's resource_hash for that.
func (r *PostgresRepository) holdsLeaseOnChain(providerID, workloadID string, entry Entry) (bool, error) {
	if entry.SubjectType != SubjectProviderAttested || entry.ChainAnchor == nil || r.leaseProviders == nil {
		return false, nil
	}
	if id, err := uuid.Parse(workloadID); err != nil || id.String() != workloadID {
		// An abandoned lease has no workload id: its STOPPED entry is filed under the commitment its
		// scheduling record carried (ADR-039 Amendment 6).
		if entry.EventType != "STOPPED" || !isCommitmentSubject(workloadID) {
			return false, nil
		}
	}
	account, found, err := r.leaseProviders.LeaseProviderAtBlock(entry.ChainAnchor.LeaseID, entry.ChainAnchor.BlockHash)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrAnchorCheckUnavailable, err)
	}
	digest := sha256.Sum256(account[:])
	return found && hex.EncodeToString(digest[:]) == providerID, nil
}

// isCommitmentSubject reports whether s is a 32-byte commitment as 0x and lowercase hex.
func isCommitmentSubject(s string) bool {
	digits, ok := strings.CutPrefix(s, "0x")
	raw, err := hex.DecodeString(digits)
	return ok && err == nil && len(raw) == 32 && hex.EncodeToString(raw) == digits
}

// entryAtSequence loads the entry at one sequence of a subject, if it exists.
func entryAtSequence(ctx context.Context, q rowsQuerier, subjectType SubjectType, subjectID []byte, sequence uint64) (Entry, bool, error) {
	if sequence == 0 {
		return Entry{}, false, nil
	}
	entries, err := exportSubject(ctx, q, subjectType, subjectID, sequence-1, 1)
	if err != nil {
		return Entry{}, false, err
	}
	if len(entries) == 0 || entries[0].Sequence != sequence {
		return Entry{}, false, nil
	}
	return entries[0], true, nil
}

// sameStoredEntry reports whether an incoming entry is the one already stored
// at its sequence. The event id covers the core fields and the signature covers
// the anchor and the signer, so the id, the signature and the anchor are enough.
func sameStoredEntry(stored, incoming Entry) bool {
	if stored.EventID != incoming.EventID || stored.Signature != incoming.Signature {
		return false
	}
	if (stored.ChainAnchor == nil) != (incoming.ChainAnchor == nil) {
		return false
	}
	if stored.ChainAnchor == nil {
		return true
	}
	return *stored.ChainAnchor == *incoming.ChainAnchor
}
