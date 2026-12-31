// Package createkey gives the OpenStack-style creates one shared rule for an Idempotency-Key (ADR-087): the first
// create with a key makes its resource, and a repeat with the same request returns that resource. The same key
// with another request is ErrConflict. Keys are scoped to the project and to the kind of resource.
package createkey

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrConflict is returned when a key comes with a request other than the one it first named.
var ErrConflict = errors.New("idempotency key was used for another request")

// ErrSpent is returned when the resource a key made has been deleted since: it is not an answer to a create.
var ErrSpent = errors.New("the resource made with this idempotency key was deleted")

// Stored turns the read of the resource a key names into the answer of a repeat: a resource that is not there any
// more is ErrSpent.
func Stored[T any](stored T, err, notFound error) (T, bool, error) {
	if errors.Is(err, notFound) {
		var none T
		return none, false, ErrSpent
	}
	return stored, err == nil, err
}

// Querier is what an insert needs: a pool or a transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Run makes the resource under key, once. newID mints the resource id; create inserts the resource with that id in
// the transaction it is given. It returns the resource id, and replayed true when the key already named it.
func Run(ctx context.Context, pool *pgxpool.Pool, scope, projectID, key, requestHash string,
	newID func() string, create func(ctx context.Context, q Querier, id string) error) (string, bool, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	id := newID()
	tag, err := tx.Exec(ctx, `
		INSERT INTO openstack_create_keys (project_id, scope, idempotency_key, request_hash, resource_id)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (project_id, scope, idempotency_key) DO NOTHING`,
		projectID, scope, key, requestHash, id)
	if err != nil {
		return "", false, err
	}
	if tag.RowsAffected() == 0 {
		var storedHash, storedID string
		if err := tx.QueryRow(ctx, `
			SELECT request_hash, resource_id::text FROM openstack_create_keys
			WHERE project_id = $1 AND scope = $2 AND idempotency_key = $3`,
			projectID, scope, key).Scan(&storedHash, &storedID); err != nil {
			return "", false, err
		}
		if storedHash != requestHash {
			return "", false, ErrConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return "", false, err
		}
		return storedID, true, nil
	}
	if err := create(ctx, tx, id); err != nil {
		return "", false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", false, err
	}
	return id, false, nil
}
