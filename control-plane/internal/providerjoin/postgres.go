package providerjoin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/keyinforce"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

type PostgresRepository struct {
	pool *pgxpool.Pool
}

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

// ProviderIdentity returns a provider's account and key in force (ADR-045 Amendment 9 §1). A provider whose key in
// force is pending or unknown is refused, and so is one whose last read is older than the configured age.
func (r *PostgresRepository) ProviderIdentity(ctx context.Context, providerID string) (ProviderIdentity, error) {
	var identity ProviderIdentity
	var nodeStatus int16
	var rotated, pending, unknown bool
	var checkedAt *time.Time
	err := r.pool.QueryRow(ctx, `SELECT public_key, COALESCE(present_public_key, public_key), composite_public_key,
		(present_public_key IS NOT NULL AND present_public_key <> public_key), composite_key_pending, key_in_force_unknown, key_checked_at, status
		FROM providers WHERE provider_id = $1`, providerID).Scan(&identity.Account, &identity.PublicKey, &identity.CompositePublicKey, &rotated, &pending, &unknown, &checkedAt, &nodeStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProviderIdentity{}, ErrProviderNotFound
	}
	if err != nil {
		return ProviderIdentity{}, err
	}
	if err := keyinforce.CheckInForce(rotated, pending, unknown, checkedAt, keyinforce.MaxAge(), time.Now()); err != nil {
		return ProviderIdentity{}, err
	}
	identity.Status = sharedv1.NodeStatus(nodeStatus)
	return identity, nil
}

// JoinRecord reads the stored provider row for BeginJoin's early check. It makes no chain read.
func (r *PostgresRepository) JoinRecord(ctx context.Context, providerID string) (JoinRecord, error) {
	var record JoinRecord
	var rotations int64
	var status int16
	err := r.pool.QueryRow(ctx, `SELECT COALESCE(present_public_key, public_key), key_rotations, composite_key_pending,
		composite_public_key, status FROM providers WHERE provider_id = $1`, providerID,
	).Scan(&record.PublicKey, &rotations, &record.Pending, &record.CompositePublicKey, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return JoinRecord{}, nil
	}
	if err != nil {
		return JoinRecord{}, err
	}
	record.Found = true
	record.Rotations = uint64(rotations)
	record.Status = sharedv1.NodeStatus(status)
	return record, nil
}

// PruneExpiredChallenges deletes the unconsumed challenges that expired before now.
func (r *PostgresRepository) PruneExpiredChallenges(ctx context.Context, now time.Time) error {
	_, err := r.pool.Exec(ctx, `
		DELETE FROM provider_join_challenges
		WHERE expires_at < $1 AND consumed_at IS NULL`, now)
	return err
}

// DeleteChallenge removes one unconsumed challenge.
func (r *PostgresRepository) DeleteChallenge(ctx context.Context, challengeID string) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM provider_join_challenges
		WHERE challenge_id = $1 AND consumed_at IS NULL`, challengeID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// EvictOldestChallenges deletes the n oldest unconsumed, unexpired challenges.
func (r *PostgresRepository) EvictOldestChallenges(ctx context.Context, now time.Time, n int) error {
	_, err := r.pool.Exec(ctx, `
		DELETE FROM provider_join_challenges
		WHERE challenge_id IN (
			SELECT challenge_id FROM provider_join_challenges
			WHERE expires_at >= $1 AND consumed_at IS NULL
			ORDER BY expires_at ASC
			LIMIT $2)`, now, n)
	return err
}

// CountPendingChallenges counts the unconsumed, unexpired challenges, and those for publicKey.
func (r *PostgresRepository) CountPendingChallenges(ctx context.Context, publicKey []byte, now time.Time) (int, int, error) {
	var total, forKey int
	err := r.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE public_key = $1)
		FROM provider_join_challenges
		WHERE expires_at >= $2 AND consumed_at IS NULL`, publicKey, now).Scan(&total, &forKey)
	if err != nil {
		return 0, 0, err
	}
	return total, forKey, nil
}

// ChallengeByBeginRequest returns the challenge stored for a BeginJoin request id, if any.
func (r *PostgresRepository) ChallengeByBeginRequest(ctx context.Context, requestID string) (Challenge, bool, error) {
	challenge, err := r.challengeByBeginRequestID(ctx, requestID)
	if errors.Is(err, ErrChallengeNotFound) {
		return Challenge{}, false, nil
	}
	if err != nil {
		return Challenge{}, false, err
	}
	return challenge, true, nil
}

func (r *PostgresRepository) CreateOrGetChallenge(ctx context.Context, candidate Challenge) (Challenge, error) {
	command, err := r.pool.Exec(ctx, `
		INSERT INTO provider_join_challenges (
			challenge_id, begin_request_id, request_hash, public_key,
			protocol_version, agent_version, agent_endpoint, nonce, expires_at,
			composite_public_key, account, rotations, join_version
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (begin_request_id) DO NOTHING`,
		candidate.ChallengeID, candidate.BeginRequestID, candidate.RequestHash[:],
		candidate.PublicKey, candidate.ProtocolVersion, candidate.AgentVersion,
		candidate.AgentEndpoint, candidate.Nonce, candidate.ExpiresAt,
		nilIfEmpty(candidate.CompositePublicKey), nilIfEmpty(candidate.Account),
		int64(candidate.Rotations), int32(candidate.JoinVersion),
	)
	if err != nil {
		return Challenge{}, err
	}
	if command.RowsAffected() == 1 {
		return candidate, nil
	}

	stored, err := r.challengeByBeginRequestID(ctx, candidate.BeginRequestID)
	if err != nil {
		return Challenge{}, err
	}
	if stored.RequestHash != candidate.RequestHash {
		return Challenge{}, ErrConflict
	}
	return stored, nil
}

func (r *PostgresRepository) GetChallenge(ctx context.Context, challengeID string) (Challenge, error) {
	return scanChallenge(r.pool.QueryRow(ctx, `
		SELECT challenge_id, begin_request_id, request_hash, public_key,
		       protocol_version, agent_version, agent_endpoint, nonce, expires_at,
		       composite_public_key, account, rotations, join_version
		FROM provider_join_challenges
		WHERE challenge_id = $1`, challengeID))
}

func (r *PostgresRepository) CompleteJoin(ctx context.Context, completion Completion) (result Completion, err error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return Completion{}, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()

	var existingChallengeID, existingProviderID string
	var existingRequestHash []byte
	var existingRegisteredAt time.Time
	var existingStatus int16
	err = tx.QueryRow(ctx, `
		SELECT c.challenge_id, c.request_hash, c.provider_id, c.registered_at, p.status
		FROM provider_join_completions c
		JOIN providers p ON p.provider_id = c.provider_id
		WHERE c.request_id = $1`, completion.RequestID,
	).Scan(&existingChallengeID, &existingRequestHash, &existingProviderID, &existingRegisteredAt, &existingStatus)
	if err == nil {
		if existingChallengeID != completion.Challenge.ChallengeID || !bytes.Equal(existingRequestHash, completion.RequestHash[:]) {
			return Completion{}, ErrConflict
		}
		if sharedv1.NodeStatus(existingStatus) == sharedv1.NodeStatus_NODE_STATUS_REVOKED {
			return Completion{}, ErrProviderRevoked
		}
		completion.ProviderID = existingProviderID
		completion.RegisteredAt = existingRegisteredAt
		completion.Status = sharedv1.NodeStatus(existingStatus)
		if err = tx.Commit(ctx); err != nil {
			return Completion{}, err
		}
		return completion, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Completion{}, err
	}

	var nonce, publicKey, challengeComposite []byte
	var expiresAt time.Time
	var consumedAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT nonce, public_key, expires_at, consumed_at, composite_public_key
		FROM provider_join_challenges
		WHERE challenge_id = $1
		FOR UPDATE`, completion.Challenge.ChallengeID,
	).Scan(&nonce, &publicKey, &expiresAt, &consumedAt, &challengeComposite)
	if errors.Is(err, pgx.ErrNoRows) {
		return Completion{}, ErrChallengeNotFound
	}
	if err != nil {
		return Completion{}, err
	}
	if consumedAt != nil {
		return Completion{}, ErrChallengeConsumed
	}
	if !completion.RegisteredAt.Before(expiresAt) {
		return Completion{}, ErrChallengeExpired
	}
	if !bytes.Equal(nonce, completion.Challenge.Nonce) || !bytes.Equal(publicKey, completion.Challenge.PublicKey) ||
		!bytes.Equal(challengeComposite, completion.Challenge.CompositePublicKey) {
		return Completion{}, ErrConflict
	}
	// The provider row is keyed by sha256(account) and holds the account in public_key (ADR-045 Amendment 9 §1). A
	// revoked provider changes nothing. The row is created or refreshed here; its key in force is stored by keyinforce's
	// rules in this transaction, from the finalized read CompleteJoin made before it.
	var registeredStatus int16
	err = tx.QueryRow(ctx, `
		SELECT status FROM providers WHERE provider_id = $1 FOR UPDATE`,
		completion.ProviderID,
	).Scan(&registeredStatus)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Completion{}, err
	}
	if errors.Is(err, pgx.ErrNoRows) && !completion.ChainRegistered {
		// A new provider has never been active, so it takes one of the places for such providers. A repeat
		// join of a provider already stored, or one the chain already shows as registered, needs none.
		if err = reserveNeverActiveSlot(ctx, tx); err != nil {
			return Completion{}, err
		}
	}
	if sharedv1.NodeStatus(registeredStatus) == sharedv1.NodeStatus_NODE_STATUS_REVOKED {
		return Completion{}, ErrProviderRevoked
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO providers (
			provider_id, public_key, protocol_version, agent_version,
			agent_endpoint, capabilities, status, registered_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (provider_id) DO UPDATE SET
			protocol_version = EXCLUDED.protocol_version,
			agent_version = EXCLUDED.agent_version,
			agent_endpoint = EXCLUDED.agent_endpoint,
			capabilities = EXCLUDED.capabilities`,
		completion.ProviderID, completion.Challenge.Account, completion.Challenge.ProtocolVersion,
		completion.Challenge.AgentVersion, completion.Challenge.AgentEndpoint,
		completion.Capabilities, int16(completion.Status), completion.RegisteredAt,
	)
	if err != nil {
		return Completion{}, err
	}
	var accountKey, presentKey [32]byte
	copy(accountKey[:], completion.Challenge.Account)
	copy(presentKey[:], publicKey)
	err = keyinforce.ApplyTx(ctx, tx, keyinforce.Key{
		Account:    accountKey,
		PresentKey: presentKey,
		Rotations:  completion.ChainRotations,
		Block:      completion.ChainBlock,
	})
	switch {
	case err == nil:
	case errors.Is(err, keyinforce.ErrKeyInUse):
		return Completion{}, ErrKeyHeldElsewhere
	case errors.Is(err, keyinforce.ErrOlderBlock), errors.Is(err, keyinforce.ErrSmallerCounter):
		return Completion{}, ErrChainReadStale
	case errors.Is(err, keyinforce.ErrSameCounter):
		return Completion{}, ErrKeyChangedAtCounter
	default:
		return Completion{}, err
	}

	// ADR-050 and ADR-045 Amendment 9 §3, composite key. A pending account completes with its composite key, which is
	// its first since the rotation. The first composite key of a counter is final until the next rotation: a
	// different one is refused. A join without one keeps the registered key, and a pending account refuses to join
	// without one, so it can never fall back to Ed25519 alone.
	var storedComposite []byte
	var pending bool
	err = tx.QueryRow(ctx, `
		SELECT composite_public_key, composite_key_pending FROM providers WHERE provider_id = $1`,
		completion.ProviderID,
	).Scan(&storedComposite, &pending)
	if err != nil {
		return Completion{}, err
	}
	switch {
	case len(challengeComposite) == 0:
		if pending {
			return Completion{}, ErrPendingNeedsComposite
		}
	case pending || len(storedComposite) == 0:
		_, err = tx.Exec(ctx, `
			UPDATE providers SET composite_public_key = $2, composite_key_pending = false WHERE provider_id = $1`,
			completion.ProviderID, challengeComposite,
		)
		if err != nil {
			return Completion{}, err
		}
	case !bytes.Equal(storedComposite, challengeComposite):
		return Completion{}, ErrCompositeKeyMismatch
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO provider_chain_registrations (provider_id, state)
		VALUES ($1, 'READY')
		ON CONFLICT (provider_id) DO NOTHING`, completion.ProviderID)
	if err != nil {
		return Completion{}, err
	}
	_, err = tx.Exec(ctx, `
		UPDATE provider_join_challenges
		SET consumed_at = $2, provider_id = $3
		WHERE challenge_id = $1`,
		completion.Challenge.ChallengeID, completion.RegisteredAt, completion.ProviderID,
	)
	if err != nil {
		return Completion{}, err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO provider_join_completions (
			request_id, challenge_id, request_hash, provider_id, registered_at
		) VALUES ($1, $2, $3, $4, $5)`,
		completion.RequestID, completion.Challenge.ChallengeID,
		completion.RequestHash[:], completion.ProviderID, completion.RegisteredAt,
	)
	if err != nil {
		return Completion{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Completion{}, err
	}
	return completion, nil
}

func (r *PostgresRepository) ActivateProvider(ctx context.Context, providerID string, finalization ChainFinalization) (result Completion, err error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return Completion{}, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()

	var currentStatus int16
	err = tx.QueryRow(ctx, `SELECT status FROM providers WHERE provider_id = $1 FOR UPDATE`, providerID).Scan(&currentStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return Completion{}, ErrProviderNotFound
	}
	if err != nil {
		return Completion{}, err
	}
	if sharedv1.NodeStatus(currentStatus) == sharedv1.NodeStatus_NODE_STATUS_REVOKED {
		return Completion{}, ErrProviderRevoked
	}

	command, err := tx.Exec(ctx, `
		UPDATE providers
		SET status = $2, activated_at = COALESCE(activated_at, now()), updated_at = now()
		WHERE provider_id = $1`, providerID, int16(sharedv1.NodeStatus_NODE_STATUS_ACTIVE))
	if err != nil {
		return Completion{}, err
	}
	if command.RowsAffected() != 1 {
		return Completion{}, ErrProviderNotFound
	}
	_, err = tx.Exec(ctx, `
		UPDATE provider_chain_registrations
		SET state = 'FINALIZED', extrinsic_hash = $2, finalized_block_hash = $3,
		    finalized_block_number = $4, finalized_at = now(), updated_at = now(), last_error = NULL
		WHERE provider_id = $1`, providerID, finalization.ExtrinsicHash,
		finalization.FinalizedBlockHash, finalization.FinalizedBlockNumber)
	if err != nil {
		return Completion{}, err
	}
	err = tx.QueryRow(ctx, `
		SELECT c.request_id, c.provider_id, c.registered_at
		FROM provider_join_completions c
		WHERE c.provider_id = $1
		ORDER BY c.registered_at
		LIMIT 1`, providerID).Scan(&result.RequestID, &result.ProviderID, &result.RegisteredAt)
	if err != nil {
		return Completion{}, err
	}
	result.Status = sharedv1.NodeStatus_NODE_STATUS_ACTIVE
	if err = tx.Commit(ctx); err != nil {
		return Completion{}, err
	}
	return result, nil
}

// RevokeProvider implements ADR-027 §4's operator-only revocation path:
// controlplane-admin revoke-provider is the sole caller. Writing
// providers.status = REVOKED here is the entire authoritative act --
// PostgresRegistry.ListActive's existing WHERE status = $1 filter (see
// control-plane/internal/agentmanager/directory.go) excludes this provider
// from scheduling starting with the very next read, with no separate
// mechanism. Connectivity revocation (the Redis-backed live set
// pki.RedisRevocationStore checks on every handshake/RPC) is deliberately
// not written here: pki.Reconciler sweeps this exact status change into
// Redis on its own short period, keeping this method free of any
// dependency on Redis or on the pki package.
func (r *PostgresRepository) RevokeProvider(ctx context.Context, providerID string) error {
	command, err := r.pool.Exec(ctx, `
		UPDATE providers SET status = $2, updated_at = now() WHERE provider_id = $1`,
		providerID, int16(sharedv1.NodeStatus_NODE_STATUS_REVOKED))
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrProviderNotFound
	}
	return nil
}

// ListRevokedProviderIDs implements pki.RevokedProviderSource: the
// authoritative (Postgres) read side pki.Reconciler sweeps into Redis.
func (r *PostgresRepository) ListRevokedProviderIDs(ctx context.Context) ([]string, error) {
	rows, err := r.pool.Query(ctx, `SELECT provider_id FROM providers WHERE status = $1`, int16(sharedv1.NodeStatus_NODE_STATUS_REVOKED))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// DueChainRegistrations implements ChainRegistrationStore for the
// Reconciler: providers whose outbox row is READY or RETRY and due (no
// backoff scheduled, or the backoff has elapsed), oldest first so a
// persistently failing registration cannot starve others out of the batch.
// Revoked providers are never due: nothing is submitted on chain for them.
func (r *PostgresRepository) DueChainRegistrations(ctx context.Context, limit int) ([]PendingChainRegistration, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT cr.provider_id, p.public_key, cr.attempt_count
		FROM provider_chain_registrations cr
		JOIN providers p ON p.provider_id = cr.provider_id
		WHERE cr.state IN ('READY', 'RETRY')
		  AND (cr.next_attempt_at IS NULL OR cr.next_attempt_at <= now())
		  AND p.status <> $2
		ORDER BY cr.created_at
		LIMIT $1`, limit, int16(sharedv1.NodeStatus_NODE_STATUS_REVOKED))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var due []PendingChainRegistration
	for rows.Next() {
		var pending PendingChainRegistration
		if err := rows.Scan(&pending.ProviderID, &pending.PublicKey, &pending.AttemptCount); err != nil {
			return nil, err
		}
		due = append(due, pending)
	}
	return due, rows.Err()
}

// RecordChainRegistrationFailure implements ChainRegistrationStore.
func (r *PostgresRepository) RecordChainRegistrationFailure(ctx context.Context, providerID string, attemptErr error, nextAttemptAt time.Time, terminal bool) error {
	state := "RETRY"
	var next *time.Time
	if terminal {
		state = "FAILED"
	} else {
		next = &nextAttemptAt
	}
	command, err := r.pool.Exec(ctx, `
		UPDATE provider_chain_registrations
		SET state = $2, attempt_count = attempt_count + 1, next_attempt_at = $3,
		    last_error = $4, updated_at = now()
		WHERE provider_id = $1`,
		providerID, state, next, attemptErr.Error())
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrProviderNotFound
	}
	return nil
}

// RecordChainRegistrationBusy implements ChainRegistrationStore. It schedules the
// next attempt and leaves attempt_count alone: a busy refusal sent nothing (NL7).
func (r *PostgresRepository) RecordChainRegistrationBusy(ctx context.Context, providerID string, attemptErr error, nextAttemptAt time.Time) error {
	command, err := r.pool.Exec(ctx, `
		UPDATE provider_chain_registrations
		SET state = 'RETRY', next_attempt_at = $2, last_error = $3, updated_at = now()
		WHERE provider_id = $1 AND state IN ('READY', 'RETRY')`,
		providerID, nextAttemptAt, attemptErr.Error())
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrProviderNotFound
	}
	return nil
}

func (r *PostgresRepository) challengeByBeginRequestID(ctx context.Context, requestID string) (Challenge, error) {
	return scanChallenge(r.pool.QueryRow(ctx, `
		SELECT challenge_id, begin_request_id, request_hash, public_key,
		       protocol_version, agent_version, agent_endpoint, nonce, expires_at,
		       composite_public_key, account, rotations, join_version
		FROM provider_join_challenges
		WHERE begin_request_id = $1`, requestID))
}

type rowScanner interface {
	Scan(...any) error
}

func scanChallenge(row rowScanner) (Challenge, error) {
	var challenge Challenge
	var requestHash []byte
	var rotations *int64
	var joinVersion *int32
	err := row.Scan(
		&challenge.ChallengeID, &challenge.BeginRequestID, &requestHash,
		&challenge.PublicKey, &challenge.ProtocolVersion, &challenge.AgentVersion,
		&challenge.AgentEndpoint, &challenge.Nonce, &challenge.ExpiresAt,
		&challenge.CompositePublicKey, &challenge.Account, &rotations, &joinVersion,
	)
	if rotations != nil {
		challenge.Rotations = uint64(*rotations)
	}
	if joinVersion != nil {
		challenge.JoinVersion = uint32(*joinVersion)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return Challenge{}, ErrChallengeNotFound
	}
	if err != nil {
		return Challenge{}, err
	}
	if len(requestHash) != sha256.Size {
		return Challenge{}, errors.New("invalid stored request hash")
	}
	copy(challenge.RequestHash[:], requestHash)
	return challenge, nil
}

// nilIfEmpty stores an absent composite key as SQL NULL, not an empty bytea.
func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// RecordCertificate stores a serial issued to providerID with the counter the issuing join proved. A serial is unique, so a
// repeat is an error.
func (r *PostgresRepository) RecordCertificate(ctx context.Context, serial, providerID string, rotations uint64, expiresAt time.Time) error {
	if rotations > math.MaxInt64 {
		return errors.New("certificate counter is out of range")
	}
	// a row whose certificate has expired can never be presented again, so it is pruned as a new one is recorded.
	if _, err := r.pool.Exec(ctx, `DELETE FROM provider_certificates WHERE expires_at < now()`); err != nil {
		return err
	}
	_, err := r.pool.Exec(ctx, `INSERT INTO provider_certificates (serial, provider_id, rotations, expires_at) VALUES ($1, $2, $3, $4)`,
		serial, providerID, int64(rotations), expiresAt)
	return err
}

// CertificateRecord returns the provider and counter a serial was issued with, and whether the serial is on record.
func (r *PostgresRepository) CertificateRecord(ctx context.Context, serial string) (string, uint64, bool, error) {
	var providerID string
	var rotations int64
	err := r.pool.QueryRow(ctx, `SELECT provider_id, rotations FROM provider_certificates WHERE serial = $1`, serial).
		Scan(&providerID, &rotations)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	return providerID, uint64(rotations), true, nil
}

// ProviderRotations returns the provider's stored counter. It applies the same key-in-force gate as ProviderIdentity, and makes no
// chain read.
func (r *PostgresRepository) ProviderRotations(ctx context.Context, providerID string) (uint64, error) {
	var rotated, pending, unknown bool
	var checkedAt *time.Time
	var rotations int64
	err := r.pool.QueryRow(ctx, `SELECT key_rotations,
		(present_public_key IS NOT NULL AND present_public_key <> public_key), composite_key_pending, key_in_force_unknown, key_checked_at
		FROM providers WHERE provider_id = $1`, providerID).Scan(&rotations, &rotated, &pending, &unknown, &checkedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// An unknown provider has no key in force to vouch for, so a certificate that names it is refused.
		return 0, fmt.Errorf("%w: the provider is not on record", keyinforce.ErrNotInForce)
	}
	if err != nil {
		return 0, err
	}
	if err := keyinforce.CheckInForce(rotated, pending, unknown, checkedAt, keyinforce.MaxAge(), time.Now()); err != nil {
		return 0, err
	}
	return uint64(rotations), nil
}

// RenewCertificateRecord stores newSerial with the counter of currentSerial. In one transaction it locks the provider's row, and
// refuses unless currentSerial is on record for this provider and its counter equals the provider's present counter: a rotation
// that lands between the signature check and this insert is therefore never given a certificate for the new key.
func (r *PostgresRepository) RenewCertificateRecord(ctx context.Context, providerID, currentSerial, newSerial string, expiresAt time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var present int64
	if err := tx.QueryRow(ctx, `SELECT key_rotations FROM providers WHERE provider_id = $1 FOR UPDATE`, providerID).Scan(&present); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrProviderNotFound
		}
		return err
	}
	var recorded int64
	err = tx.QueryRow(ctx, `SELECT rotations FROM provider_certificates WHERE serial = $1 AND provider_id = $2`,
		currentSerial, providerID).Scan(&recorded)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrCertificateNotRecorded
	}
	if err != nil {
		return err
	}
	if recorded != present {
		return ErrCertificateStale
	}
	if _, err := tx.Exec(ctx, `DELETE FROM provider_certificates WHERE expires_at < now()`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO provider_certificates (serial, provider_id, rotations, expires_at) VALUES ($1, $2, $3, $4)`,
		newSerial, providerID, recorded, expiresAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ChargeChainRead counts one chain read against a challenge. It counts nothing, and reports false, once max reads are used.
func (r *PostgresRepository) ChargeChainRead(ctx context.Context, challengeID string, max int) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE provider_join_challenges
		SET chain_reads = chain_reads + 1
		WHERE challenge_id = $1 AND chain_reads < $2`, challengeID, max)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// HighestKeyBlock returns the highest block at which a stored provider's key was read, or 0 when none is stored.
func (r *PostgresRepository) HighestKeyBlock(ctx context.Context) (uint64, error) {
	var block *int64
	if err := r.pool.QueryRow(ctx, `SELECT MAX(key_in_force_block) FROM providers`).Scan(&block); err != nil {
		return 0, err
	}
	if block == nil || *block < 0 {
		return 0, nil
	}
	return uint64(*block), nil
}

// neverActiveLockName keys the advisory lock that serialises the count of never-active providers.
const neverActiveLockName = "providerjoin.never-active"

// reserveNeverActiveSlot refuses a new provider while MaxNeverActiveProviders providers that are not
// revoked have never been active. The lock is held to the end of the transaction, so the count and the
// insert it guards cannot be overtaken by another join that also takes the last place.
func reserveNeverActiveSlot(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, neverActiveLockName); err != nil {
		return err
	}
	var never int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM providers WHERE activated_at IS NULL AND status <> $1`,
		int16(sharedv1.NodeStatus_NODE_STATUS_REVOKED),
	).Scan(&never); err != nil {
		return err
	}
	if never >= MaxNeverActiveProviders {
		return ErrTooManyNeverActive
	}
	return nil
}

// PruneNeverActive removes up to 100 providers that joined, have never been active, have no finalized chain
// registration, and joined more than maxAge before now. Each one goes with its outbox row and its join
// records, in its own transaction under the never-active lock. A provider still referenced elsewhere is kept:
// its delete is refused by a foreign key, and a later run tries again. It returns how many were removed.
func (r *PostgresRepository) PruneNeverActive(ctx context.Context, now time.Time, maxAge time.Duration) (int, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT p.provider_id FROM providers p
		WHERE p.activated_at IS NULL AND p.status <> $1 AND p.registered_at < $2
		  AND NOT EXISTS (SELECT 1 FROM provider_chain_registrations c
		                  WHERE c.provider_id = p.provider_id AND c.state = 'FINALIZED')
		ORDER BY p.registered_at
		LIMIT 100`, int16(sharedv1.NodeStatus_NODE_STATUS_REVOKED), now.Add(-maxAge))
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	removed := 0
	for _, id := range ids {
		ok, err := r.removeNeverActive(ctx, id, now.Add(-maxAge))
		if err != nil {
			return removed, err
		}
		if ok {
			removed++
		}
	}
	return removed, nil
}

// removeNeverActive removes one never-active provider, if it still qualifies under the lock.
func (r *PostgresRepository) removeNeverActive(ctx context.Context, providerID string, before time.Time) (bool, error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, neverActiveLockName); err != nil {
		return false, err
	}
	var one int
	err = tx.QueryRow(ctx, `
		SELECT 1 FROM providers
		WHERE provider_id = $1 AND activated_at IS NULL AND status <> $2 AND registered_at < $3
		  AND NOT EXISTS (SELECT 1 FROM provider_chain_registrations c
		                  WHERE c.provider_id = providers.provider_id AND c.state = 'FINALIZED')
		FOR UPDATE`, providerID, int16(sharedv1.NodeStatus_NODE_STATUS_REVOKED), before,
	).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	steps := []string{
		`DELETE FROM provider_chain_registrations WHERE provider_id = $1`,
		`UPDATE provider_join_challenges SET provider_id = NULL WHERE provider_id = $1`,
		`DELETE FROM provider_join_completions WHERE provider_id = $1`,
		`DELETE FROM providers WHERE provider_id = $1`,
	}
	for _, step := range steps {
		if _, err := tx.Exec(ctx, step, providerID); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return false, nil // still referenced elsewhere: kept
			}
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// RunNeverActivePruning removes never-active providers older than maxAge, every interval, until ctx ends.
// A failed run is logged and the loop goes on.
func RunNeverActivePruning(ctx context.Context, repo *PostgresRepository, every, maxAge time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		n, err := repo.PruneNeverActive(ctx, time.Now(), maxAge)
		if err != nil && ctx.Err() == nil {
			log.Printf("providerjoin: pruning never-active providers failed after %d: %v", n, err)
			continue
		}
		if n > 0 {
			log.Printf("providerjoin: %d never-active provider(s) older than %s removed", n, maxAge)
		}
	}
}
