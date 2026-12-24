// Package keyinforce keeps, for each provider account, the Ed25519 key its
// Agent signs with now, the chain's rotation counter for it, and the block the
// key was read at (ADR-045 Amendment 9 §1, slice A1, issue #793).
//
// The account (providers.public_key) never changes. A rotation changes only the
// key in force and its composite key, and the counter only goes up. This
// package is the one place that writes those values, so the rules below hold
// for every caller:
//
//   - a counter smaller than the stored one is refused, also after a restart,
//     because the counter is in Postgres, not in memory;
//   - the same counter with another key, or another composite key, is refused:
//     the key in force changes only when the counter goes up;
//   - a block older than the stored one is refused, for the same counter or a
//     higher one: the counter goes up only with the block it was read at;
//   - a read of the same counter and key without the composite key may move the
//     block on, but it does not change the composite key;
//   - a rotation read before its composite key is known is stored at once, marked
//     composite_key_pending, and completed by the matching composite key; a
//     pending provider is refused by every reader that needs the composite key;
//   - the key in force and its composite key change in one statement, so the
//     composite CHECK (migration 000042) refuses a half-applied rotation, and a
//     unique index refuses two providers with the same key in force.
//
// Nothing calls Apply yet. The chain reader that feeds it, and the signature
// checks that read the key in force, come in slices A2 and A3. Until then every
// provider keeps the key it joined with.
package keyinforce

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Key is one provider's key in force, as stored.
type Key struct {
	// Account is the provider's account: providers.public_key, immutable.
	Account [32]byte
	// PresentKey is the Ed25519 key the Agent signs with now. It equals Account
	// until the first rotation is stored.
	PresentKey [32]byte
	// CompositePublicKey is the Ed25519 + ML-DSA-65 key that starts with
	// PresentKey, or nil when the provider has none (or it is pending).
	CompositePublicKey []byte
	// CompositeKeyPending is set by the store, never by a caller of Apply: the
	// rotation to PresentKey was read without its composite key, which a
	// provider that had one must bring before it is accepted again.
	CompositeKeyPending bool
	// Rotations is the chain's Keys::Rotations counter for Account.
	Rotations uint64
	// Block is the finalized block the key in force was read at.
	Block uint64
	// CheckedAt is when this key in force was last stored from a chain read. It is zero for a
	// provider that was never read.
	CheckedAt time.Time
	// Unknown is set when a rotation the chain shows could not be stored: the provider is then refused
	// until a later read stores it (ADR-045 Amendment 9 §1).
	Unknown bool
}

var (
	ErrUnknownProvider = errors.New("keyinforce: no provider has this account")
	ErrSmallerCounter  = errors.New("keyinforce: the rotation counter is smaller than the stored one")
	ErrSameCounter     = errors.New("keyinforce: the stored rotation counter already names a different key")
	ErrOlderBlock      = errors.New("keyinforce: the block is older than the stored read")
	ErrKeyInUse        = errors.New("keyinforce: another provider already has this key in force")
)

// Store reads and writes the key in force in Postgres.
type Store struct {
	pool *pgxpool.Pool
}

// New returns a Store over pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Current returns the key in force of account.
func (s *Store) Current(ctx context.Context, account [32]byte) (Key, error) {
	return readKey(ctx, s.pool, account, false)
}

// MarkUnknown flags account as having a key in force that the store cannot
// vouch for. It keeps the stored key and counter, so nothing older comes back,
// and the flag clears with the next stored read.
//
// The mark keeps the highest rotation and block it could not store (RA43). A stored read clears the mark only at or
// above that pair, so an older read cannot make the replaced key good again.
func (s *Store) MarkUnknown(ctx context.Context, account [32]byte, rotations, block uint64) error {
	tag, err := s.pool.Exec(ctx, `UPDATE providers
		SET key_in_force_unknown = true,
		    key_unknown_rotations = CASE WHEN COALESCE(key_unknown_rotations, -1) < $2 OR (COALESCE(key_unknown_rotations, -1) = $2 AND COALESCE(key_unknown_block, -1) < $3) THEN $2 ELSE key_unknown_rotations END,
		    key_unknown_block = CASE WHEN COALESCE(key_unknown_rotations, -1) < $2 OR (COALESCE(key_unknown_rotations, -1) = $2 AND COALESCE(key_unknown_block, -1) < $3) THEN $3 ELSE key_unknown_block END
		WHERE public_key = $1`, account[:], int64(rotations), int64(block))
	if err != nil {
		return fmt.Errorf("keyinforce: mark key in force unknown: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrUnknownProvider
	}
	return nil
}

// Accounts lists the account of every provider, for the chain read.
func (s *Store) Accounts(ctx context.Context) ([][32]byte, error) {
	rows, err := s.pool.Query(ctx, `SELECT public_key FROM providers ORDER BY public_key`)
	if err != nil {
		return nil, fmt.Errorf("keyinforce: list accounts: %w", err)
	}
	defer rows.Close()
	var accounts [][32]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if len(raw) != 32 {
			return nil, errors.New("keyinforce: stored account is not 32 bytes")
		}
		var account [32]byte
		copy(account[:], raw)
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

// Apply stores key as the key in force of key.Account, in one transaction.
// key.CompositeKeyPending is ignored: the store sets it.
func (s *Store) Apply(ctx context.Context, key Key) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := ApplyTx(ctx, tx, key); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ApplyTx is Apply inside the caller's transaction. It locks the provider row itself and does not commit: the join
// stores its provider row and this key in one transaction.
func ApplyTx(ctx context.Context, tx pgx.Tx, key Key) error {
	if key.Rotations > math.MaxInt64 || key.Block > math.MaxInt64 {
		return errors.New("keyinforce: counter or block does not fit the stored bigint")
	}
	stored, err := readKey(ctx, tx, key.Account, true)
	if err != nil {
		return err
	}
	next := Key{
		Account:            key.Account,
		PresentKey:         key.PresentKey,
		CompositePublicKey: key.CompositePublicKey,
		Rotations:          key.Rotations,
		Block:              key.Block,
	}
	switch {
	case key.Rotations < stored.Rotations:
		return ErrSmallerCounter
	case key.Rotations == stored.Rotations:
		if key.PresentKey != stored.PresentKey {
			return ErrSameCounter
		}
		if key.Block < stored.Block {
			return ErrOlderBlock
		}
		// The composite key is only compared when this read has one, so a
		// reader without it can still move the block on.
		next.CompositePublicKey = stored.CompositePublicKey
		next.CompositeKeyPending = stored.CompositeKeyPending
		if key.CompositePublicKey != nil {
			if stored.CompositePublicKey != nil && !bytes.Equal(key.CompositePublicKey, stored.CompositePublicKey) {
				return ErrSameCounter
			}
			if stored.CompositePublicKey == nil && !stored.CompositeKeyPending {
				return ErrSameCounter
			}
			next.CompositePublicKey = key.CompositePublicKey
			next.CompositeKeyPending = false
		}
	default:
		if key.Block < stored.Block {
			return ErrOlderBlock
		}
		// A rotation read without its composite key is pending when the provider
		// had one, or was already pending: it is not accepted as Ed25519 alone.
		next.CompositeKeyPending = key.CompositePublicKey == nil &&
			(stored.CompositePublicKey != nil || stored.CompositeKeyPending)
	}
	return update(ctx, tx, next)
}

// queryer is the part of pgx that readKey needs, so it can run in or out of a
// transaction.
type queryer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func readKey(ctx context.Context, q queryer, account [32]byte, lock bool) (Key, error) {
	query := `SELECT COALESCE(present_public_key, public_key), composite_public_key, composite_key_pending,
		key_rotations, key_in_force_block, key_checked_at, key_in_force_unknown
		FROM providers WHERE public_key = $1`
	if lock {
		query += ` FOR UPDATE`
	}
	var present, composite []byte
	var pending, unknown bool
	var rotations int64
	var block *int64
	var checkedAt *time.Time
	err := q.QueryRow(ctx, query, account[:]).Scan(&present, &composite, &pending, &rotations, &block, &checkedAt, &unknown)
	if errors.Is(err, pgx.ErrNoRows) {
		return Key{}, ErrUnknownProvider
	}
	if err != nil {
		return Key{}, fmt.Errorf("keyinforce: read key in force: %w", err)
	}
	key := Key{
		Account:             account,
		CompositePublicKey:  composite,
		CompositeKeyPending: pending,
		Rotations:           uint64(rotations),
		Unknown:             unknown,
	}
	if checkedAt != nil {
		key.CheckedAt = *checkedAt
	}
	if len(present) != len(key.PresentKey) {
		return Key{}, errors.New("keyinforce: stored present key is not 32 bytes")
	}
	copy(key.PresentKey[:], present)
	if block != nil {
		key.Block = uint64(*block)
	}
	return key, nil
}

func update(ctx context.Context, tx pgx.Tx, key Key) error {
	// The read time moves only when the finalized block advances (RA44): a frozen head stays stale. The mark stays
	// unless this read is at or above the pair it could not store (RA43).
	_, err := tx.Exec(ctx, `UPDATE providers
		SET present_public_key = $2, composite_public_key = $3, composite_key_pending = $4,
		    key_rotations = $5,
		    key_checked_at = CASE WHEN $6 > COALESCE(key_in_force_block, -1) THEN now() ELSE key_checked_at END,
		    key_in_force_block = $6,
		    key_in_force_unknown = (key_in_force_unknown AND ($5 < COALESCE(key_unknown_rotations, 0) OR ($5 = COALESCE(key_unknown_rotations, 0) AND $6 < COALESCE(key_unknown_block, 0)))),
		    key_unknown_rotations = CASE WHEN ($5 < COALESCE(key_unknown_rotations, 0) OR ($5 = COALESCE(key_unknown_rotations, 0) AND $6 < COALESCE(key_unknown_block, 0))) THEN key_unknown_rotations ELSE NULL END,
		    key_unknown_block = CASE WHEN ($5 < COALESCE(key_unknown_rotations, 0) OR ($5 = COALESCE(key_unknown_rotations, 0) AND $6 < COALESCE(key_unknown_block, 0))) THEN key_unknown_block ELSE NULL END
		WHERE public_key = $1`,
		key.Account[:], key.PresentKey[:], key.CompositePublicKey, key.CompositeKeyPending,
		int64(key.Rotations), int64(key.Block))
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrKeyInUse
	}
	if err != nil {
		return fmt.Errorf("keyinforce: store key in force: %w", err)
	}
	return nil
}
