package userauth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresRepository struct{ pool *pgxpool.Pool }

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

func (r *PostgresRepository) CreateUser(ctx context.Context, displayName string) (User, error) {
	// Role is not in the INSERT column list -- the migration's
	// DEFAULT 'tenant' applies, and Role is set explicitly here to match
	// it, rather than left as Go's zero-value "" (which is not a valid
	// role per ValidRole).
	user := User{UserID: uuid.NewString(), DisplayName: displayName, CreatedAt: time.Now().UTC(), Role: RoleTenant}
	if _, err := r.pool.Exec(ctx, `INSERT INTO users (user_id, display_name, created_at) VALUES ($1,$2,$3)`, user.UserID, user.DisplayName, user.CreatedAt); err != nil {
		return User{}, err
	}
	return user, nil
}

func (r *PostgresRepository) CreateAPIKey(ctx context.Context, userID string) (APIKey, error) {
	return r.CreateAPIKeyWithExpiry(ctx, userID, nil)
}

func (r *PostgresRepository) CreateAPIKeyWithExpiry(ctx context.Context, userID string, expiresAt *time.Time) (APIKey, error) {
	return r.createAPIKey(ctx, userID, nil, expiresAt)
}

func (r *PostgresRepository) CreateAPIKeyForProject(ctx context.Context, userID, projectID string, expiresAt *time.Time) (APIKey, error) {
	return r.createAPIKey(ctx, userID, &projectID, expiresAt)
}

func (r *PostgresRepository) createAPIKey(ctx context.Context, userID string, projectID *string, expiresAt *time.Time) (APIKey, error) {
	raw, hash, prefix, err := GenerateAPIKey()
	if err != nil {
		return APIKey{}, err
	}
	key := APIKey{KeyID: uuid.NewString(), UserID: userID, Prefix: prefix, Raw: raw, CreatedAt: time.Now().UTC(), ExpiresAt: expiresAt, ProjectID: projectID}
	if _, err := r.pool.Exec(ctx, `INSERT INTO api_keys (key_id, user_id, key_hash, prefix, created_at, expires_at, project_id) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		key.KeyID, key.UserID, hash[:], key.Prefix, key.CreatedAt, key.ExpiresAt, key.ProjectID); err != nil {
		return APIKey{}, err
	}
	return key, nil
}

// Authenticate looks the key up by its hash, in one round trip, and
// rejects unknown/revoked/expired keys identically as ErrInvalidKey.
// last_used_at is updated best-effort in the same statement rather than a
// second query, so a read-only replica or a busy pool can't make
// authentication itself flaky.
func (r *PostgresRepository) Authenticate(ctx context.Context, hash [32]byte) (User, error) {
	user, _, err := r.AuthenticateScoped(ctx, hash)
	return user, err
}

// AuthenticateScoped is Authenticate's real implementation, plus the
// presented key's project_id (migration 000017) in the same round trip
// -- one query, so a read-only replica or a busy pool can't make
// authentication itself flaky, the same reasoning the original
// single-query Authenticate already documented.
func (r *PostgresRepository) AuthenticateScoped(ctx context.Context, hash [32]byte) (User, *string, error) {
	var user User
	var projectID *string
	err := r.pool.QueryRow(ctx, `
		UPDATE api_keys SET last_used_at = now()
		FROM users
		WHERE api_keys.key_hash = $1
		  AND api_keys.revoked_at IS NULL
		  AND (api_keys.expires_at IS NULL OR api_keys.expires_at > now())
		  AND users.user_id = api_keys.user_id
		RETURNING users.user_id, users.display_name, users.created_at, users.role, api_keys.project_id, api_keys.subject_scope
	`, hash[:]).Scan(&user.UserID, &user.DisplayName, &user.CreatedAt, &user.Role, &projectID, &user.SubjectScope)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, nil, ErrInvalidKey
	}
	if err != nil {
		return User{}, nil, err
	}
	return user, projectID, nil
}

// APIKeyExpiry returns when an active key expires, or nil when it never does.
func (r *PostgresRepository) APIKeyExpiry(ctx context.Context, hash [32]byte) (*time.Time, error) {
	var expires *time.Time
	err := r.pool.QueryRow(ctx, `SELECT expires_at FROM api_keys WHERE key_hash = $1 AND revoked_at IS NULL`, hash[:]).Scan(&expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidKey
	}
	if err != nil {
		return nil, err
	}
	return expires, nil
}

// SetAPIKeyScope replaces an active key's subject scope. Setting the wildcard
// is an explicit operator act; nothing here grants it by default.
func (r *PostgresRepository) SetAPIKeyScope(ctx context.Context, keyID string, scope []string) error {
	if scope == nil {
		scope = []string{}
	}
	command, err := r.pool.Exec(ctx, `UPDATE api_keys SET subject_scope = $2 WHERE key_id = $1 AND revoked_at IS NULL`, keyID, scope)
	if err != nil {
		return err
	}
	if command.RowsAffected() == 0 {
		return errors.New("no active API key has that id")
	}
	return nil
}

// ListWildcardAPIKeys returns the active keys whose scope still includes the
// wildcard, so an operator can narrow them.
func (r *PostgresRepository) ListWildcardAPIKeys(ctx context.Context) ([]WildcardAPIKey, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT key_id::text, user_id::text, subject_scope
		FROM api_keys
		WHERE revoked_at IS NULL AND $1 = ANY(subject_scope)
		ORDER BY created_at`, WildcardScope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []WildcardAPIKey
	for rows.Next() {
		var key WildcardAPIKey
		if err := rows.Scan(&key.KeyID, &key.UserID, &key.SubjectScope); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (r *PostgresRepository) RevokeAPIKey(ctx context.Context, keyID string) error {
	command, err := r.pool.Exec(ctx, `UPDATE api_keys SET revoked_at = now() WHERE key_id = $1 AND revoked_at IS NULL`, keyID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrInvalidKey
	}
	return nil
}

func (r *PostgresRepository) RevokeAPIKeyByHash(ctx context.Context, hash [32]byte) error {
	command, err := r.pool.Exec(ctx, `UPDATE api_keys SET revoked_at = now() WHERE key_hash = $1 AND revoked_at IS NULL`, hash[:])
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrInvalidKey
	}
	return nil
}

// SetRole does not itself validate role against ValidRole -- the CHECK
// constraint on users.role (migrations/000012_user_roles.sql) is the
// actual, authoritative enforcement, so an invalid value fails this
// query rather than silently writing something the constraint would
// have rejected anyway. Callers still validate up front (see
// cmd/controlplane-admin's grant-role) purely to give an operator a
// clear CLI error instead of a raw Postgres constraint-violation message.
func (r *PostgresRepository) SetRole(ctx context.Context, userID string, role string) error {
	command, err := r.pool.Exec(ctx, `UPDATE users SET role = $1 WHERE user_id = $2`, role, userID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrUserNotFound
	}
	return nil
}
