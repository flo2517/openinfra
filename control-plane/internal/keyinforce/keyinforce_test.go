package keyinforce_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/keyinforce"
	"github.com/openinfra/network/internal/testsupport"
	"github.com/openinfra/network/migrations"
)

// newScratch gives a test its own schema on OPENINFRA_TEST_DATABASE_URL, with
// every migration applied, and returns a function that opens a new pool on it,
// which is what a restarted Control Plane does.
func newScratch(t *testing.T) (context.Context, func() *pgxpool.Pool) {
	t.Helper()
	databaseURL := testsupport.RequireDatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := "keyinforce_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA %q`, schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, fmt.Sprintf(`DROP SCHEMA %q CASCADE`, schema)) })
	open := func() *pgxpool.Pool {
		config, err := pgxpool.ParseConfig(databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		config.ConnConfig.RuntimeParams["search_path"] = schema
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	pool := open()
	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return ctx, open
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// insertProvider adds a provider whose account is public_key. The stored key
// in force starts as the account, the same as a provider joined before A1.
func insertProvider(t *testing.T, ctx context.Context, pool *pgxpool.Pool) [32]byte {
	t.Helper()
	var account [32]byte
	copy(account[:], randomBytes(t, 32))
	id := sha256.Sum256(account[:])
	_, err := pool.Exec(ctx, `INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, capabilities, status, registered_at)
		VALUES ($1, $2, '1', '0.1.0', '\x', 2, now())`, fmt.Sprintf("%x", id), account[:])
	if err != nil {
		t.Fatal(err)
	}
	return account
}

// rotated returns key in force at counter and block, signed (in the stored
// sense) by a new Ed25519 key with a composite key that starts with it.
func rotated(t *testing.T, account [32]byte, counter, block uint64) keyinforce.Key {
	t.Helper()
	key := keyinforce.Key{Account: account, Rotations: counter, Block: block}
	copy(key.PresentKey[:], randomBytes(t, 32))
	key.CompositePublicKey = append(key.PresentKey[:], randomBytes(t, 1952)...)
	return key
}

// rollbackSQL returns the ROLLBACK.md section for one migration.
func rollbackSQL(t *testing.T, migration string) string {
	t.Helper()
	doc, err := os.ReadFile("../../migrations/ROLLBACK.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(doc), "## "+migration+"\n\n```sql\n")
	if !found {
		t.Fatalf("ROLLBACK.md has no SQL section for %s", migration)
	}
	sql, _, found := strings.Cut(section, "```")
	if !found {
		t.Fatalf("ROLLBACK.md section for %s is not closed", migration)
	}
	return sql
}

// runAsPsql runs a rollback script the way `psql -f` does without
// ON_ERROR_STOP: one statement at a time on one connection, and it goes on
// after an error. A rollback that is safe only because it stops must fail here.
func runAsPsql(t *testing.T, ctx context.Context, pool *pgxpool.Pool, script string) {
	t.Helper()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	var buf strings.Builder
	for _, line := range strings.Split(script, "\n") {
		if buf.Len() == 0 && (strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "--")) {
			continue
		}
		buf.WriteString(line)
		buf.WriteString("\n")
		if strings.Count(buf.String(), "$$")%2 == 0 && strings.HasSuffix(strings.TrimSpace(line), ";") {
			_, _ = conn.Exec(ctx, buf.String()) // psql carries on after an error
			buf.Reset()
		}
	}
}

// TestBackfillFillsExistingProvidersAndRerunChangesNothing takes a database
// that already has providers, back to the schema before 000042, and applies
// the migration's own file to it. The rows get their key in force from their
// account, and a second run leaves them alone.
func TestBackfillFillsExistingProvidersAndRerunChangesNothing(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)

	runAsPsql(t, ctx, pool, rollbackSQL(t, "000042_provider_present_key.sql"))
	if _, err := pool.Exec(ctx, `INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, capabilities, status, registered_at)
		VALUES ('legacy', $1, '1', '0.1.0', '\x', 2, now())`, randomBytes(t, 32)); err != nil {
		t.Fatal(err)
	}
	forward, err := os.ReadFile("../../migrations/000042_provider_present_key.sql")
	if err != nil {
		t.Fatal(err)
	}
	for run := 1; run <= 2; run++ {
		if _, err := pool.Exec(ctx, string(forward)); err != nil {
			t.Fatalf("forward run %d: %v", run, err)
		}
		var mismatched int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM providers WHERE present_public_key IS DISTINCT FROM public_key OR key_rotations <> 0`).Scan(&mismatched); err != nil {
			t.Fatal(err)
		}
		if mismatched != 0 {
			t.Fatalf("after run %d, %d provider(s) do not start with their account as key in force", run, mismatched)
		}
	}
	key, err := keyinforce.New(pool).Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if key.PresentKey != account || key.Rotations != 0 {
		t.Fatalf("existing provider: key in force %x counter %d, want account %x and 0", key.PresentKey, key.Rotations, account)
	}
}

func TestCurrentIsTheAccountUntilARotationIsStored(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	key, err := keyinforce.New(pool).Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if key.PresentKey != account || key.Rotations != 0 || key.Block != 0 || key.CompositePublicKey != nil {
		t.Fatalf("new provider: %+v, want the account at counter 0", key)
	}
}

func TestAStoredRotationSurvivesARestart(t *testing.T) {
	ctx, open := newScratch(t)
	account := insertProvider(t, ctx, open())
	want := rotated(t, account, 3, 4200)
	if err := keyinforce.New(open()).Apply(ctx, want); err != nil {
		t.Fatal(err)
	}
	// A new pool is what a restarted Control Plane opens.
	got, err := keyinforce.New(open()).Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if got.PresentKey != want.PresentKey || got.Rotations != 3 || got.Block != 4200 || string(got.CompositePublicKey) != string(want.CompositePublicKey) {
		t.Fatalf("after restart got %+v, want the stored rotation", got)
	}
}

// TestASmallerCounterIsRefusedAfterARestart is the replay case: an older
// rotation, read again after the Control Plane restarted, must not put the
// old key back in force.
func TestASmallerCounterIsRefusedAfterARestart(t *testing.T) {
	ctx, open := newScratch(t)
	account := insertProvider(t, ctx, open())
	newer := rotated(t, account, 2, 500)
	if err := keyinforce.New(open()).Apply(ctx, newer); err != nil {
		t.Fatal(err)
	}
	older := rotated(t, account, 1, 300)
	err := keyinforce.New(open()).Apply(ctx, older)
	if !errors.Is(err, keyinforce.ErrSmallerCounter) {
		t.Fatalf("smaller counter after restart: %v, want ErrSmallerCounter", err)
	}
	got, err := keyinforce.New(open()).Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if got.PresentKey != newer.PresentKey || got.Rotations != 2 {
		t.Fatalf("after refusal the key in force moved: %+v", got)
	}
}

func TestTheSameCounterWithAnotherKeyIsRefused(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	first := rotated(t, account, 1, 100)
	if err := store.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	other := rotated(t, account, 1, 100)
	if err := store.Apply(ctx, other); !errors.Is(err, keyinforce.ErrSameCounter) {
		t.Fatalf("same counter, other key: %v, want ErrSameCounter", err)
	}
}

func TestAnOlderBlockWithTheSameCounterIsRefused(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	first := rotated(t, account, 1, 100)
	if err := store.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	older := first
	older.Block = 90
	if err := store.Apply(ctx, older); !errors.Is(err, keyinforce.ErrOlderBlock) {
		t.Fatalf("older block: %v, want ErrOlderBlock", err)
	}
	// The same read, again, is a no-op.
	if err := store.Apply(ctx, first); err != nil {
		t.Fatalf("repeating the stored read: %v", err)
	}
}

// TestARotationReadBeforeItsCompositeKeyIsPendingUntilItArrives: the chain
// gives the key and the counter; the composite key comes later. The new key
// must be the key in force at once, marked pending, and the old key must not
// come back. Only the matching composite key completes it.
func TestARotationReadBeforeItsCompositeKeyIsPendingUntilItArrives(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	if err := store.Apply(ctx, rotated(t, account, 1, 100)); err != nil {
		t.Fatal(err)
	}
	next := rotated(t, account, 2, 200)
	next.CompositePublicKey = nil
	if err := store.Apply(ctx, next); err != nil {
		t.Fatalf("rotation read before its composite key: %v", err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if got.PresentKey != next.PresentKey || got.Rotations != 2 || got.CompositePublicKey != nil {
		t.Fatalf("pending rotation: key in force %x counter %d composite %v, want the new key at counter 2 without a composite", got.PresentKey, got.Rotations, got.CompositePublicKey != nil)
	}
	var pending bool
	if err := pool.QueryRow(ctx, `SELECT composite_key_pending FROM providers WHERE public_key = $1`, account[:]).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if !pending {
		t.Fatal("a rotation without its composite key is not marked pending")
	}
	// The same key, now with its composite key, completes the rotation.
	next.CompositePublicKey = append(next.PresentKey[:], randomBytes(t, 1952)...)
	if err := store.Apply(ctx, next); err != nil {
		t.Fatalf("completing the rotation with its composite key: %v", err)
	}
	got, err = store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.CompositePublicKey) != string(next.CompositePublicKey) {
		t.Fatal("the composite key that arrived is not stored")
	}
	if err := pool.QueryRow(ctx, `SELECT composite_key_pending FROM providers WHERE public_key = $1`, account[:]).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending {
		t.Fatal("the rotation is still pending after its composite key arrived")
	}
}

// TestAHigherCounterAtAnOlderBlockIsRefused: the chain's counter only goes up
// with the block it was read at, so a higher counter at an older block is a
// reader that is behind or lying.
func TestAHigherCounterAtAnOlderBlockIsRefused(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	if err := store.Apply(ctx, rotated(t, account, 1, 500)); err != nil {
		t.Fatal(err)
	}
	if err := store.Apply(ctx, rotated(t, account, 2, 400)); !errors.Is(err, keyinforce.ErrOlderBlock) {
		t.Fatalf("higher counter at an older block: %v, want ErrOlderBlock", err)
	}
}

// TestTwoAccountsCannotShareAKeyInForce: a key in force names one provider.
func TestTwoAccountsCannotShareAKeyInForce(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	first := insertProvider(t, ctx, pool)
	second := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	shared := rotated(t, first, 1, 100)
	if err := store.Apply(ctx, shared); err != nil {
		t.Fatal(err)
	}
	other := rotated(t, second, 1, 100)
	other.PresentKey = shared.PresentKey
	other.CompositePublicKey = shared.CompositePublicKey
	if err := store.Apply(ctx, other); err == nil {
		t.Fatal("two providers were given the same key in force")
	}
}

// TestTheSameCounterAndKeyWithoutCompositeMovesTheBlockOn: a reader that has
// the counter and key but not the composite key must still be able to move the
// block on, or the head-age rule would refuse an honest provider.
func TestTheSameCounterAndKeyWithoutCompositeMovesTheBlockOn(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	first := rotated(t, account, 1, 100)
	if err := store.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	later := first
	later.CompositePublicKey = nil
	later.Block = 150
	if err := store.Apply(ctx, later); err != nil {
		t.Fatalf("same counter and key without composite at a later block: %v", err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if got.Block != 150 || string(got.CompositePublicKey) != string(first.CompositePublicKey) {
		t.Fatalf("block %d or composite changed by a read without one: want block 150 and the stored composite", got.Block)
	}
}

// TestTheRollbackSucceedsWhenNobodyRotatedAndAProviderJoinedAfterTheMigration:
// a provider that joins after 000042 has no present key stored (NULL). Its key
// in force is its account, so the rollback must still run when nobody rotated.
func TestTheRollbackSucceedsWhenNobodyRotatedAndAProviderJoinedAfterTheMigration(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	insertProvider(t, ctx, pool)

	runAsPsql(t, ctx, pool, rollbackSQL(t, "000042_provider_present_key.sql"))

	var columns int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'providers' AND column_name = 'present_public_key'
		AND table_schema = current_schema()`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 0 {
		t.Fatal("the rollback refused although nobody rotated: present_public_key is still there")
	}
}

// TestARollbackAfterARotationIsRefusedAndKeepsTheKeyInForce: the rollback must
// stop before it drops anything once a provider has rotated. Otherwise it drops
// the counter and the key in force, and the replaced key is back in force.
func TestARollbackAfterARotationIsRefusedAndKeepsTheKeyInForce(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	withComposite := insertProvider(t, ctx, pool)
	withoutComposite := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	rotatedWith := rotated(t, withComposite, 2, 300)
	if err := store.Apply(ctx, rotatedWith); err != nil {
		t.Fatal(err)
	}
	rotatedWithout := rotated(t, withoutComposite, 1, 200)
	rotatedWithout.CompositePublicKey = nil
	if err := store.Apply(ctx, rotatedWithout); err != nil {
		t.Fatal(err)
	}

	runAsPsql(t, ctx, pool, rollbackSQL(t, "000042_provider_present_key.sql"))

	for _, c := range []struct {
		name    string
		account [32]byte
		want    keyinforce.Key
	}{{"with composite key", withComposite, rotatedWith}, {"without composite key", withoutComposite, rotatedWithout}} {
		got, err := store.Current(ctx, c.account)
		if err != nil {
			t.Fatalf("%s: the rollback dropped the key-in-force columns: %v", c.name, err)
		}
		if got.PresentKey != c.want.PresentKey || got.Rotations != c.want.Rotations {
			t.Fatalf("%s: rollback changed the key in force: got %x at counter %d, want %x at %d", c.name, got.PresentKey, got.Rotations, c.want.PresentKey, c.want.Rotations)
		}
	}
}

// TestTheDatabaseRefusesAKeyInForceThatMovesWithoutItsComposite is the one-
// transaction rule at the database: the key in force cannot change on its own.
func TestTheDatabaseRefusesAKeyInForceThatMovesWithoutItsComposite(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	if err := keyinforce.New(pool).Apply(ctx, rotated(t, account, 1, 100)); err != nil {
		t.Fatal(err)
	}
	_, err := pool.Exec(ctx, `UPDATE providers SET present_public_key = $2 WHERE public_key = $1`, account[:], randomBytes(t, 32))
	if err == nil {
		t.Fatal("moving the key in force without its composite key was accepted")
	}
}

func TestAnUnknownAccountIsRefused(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	var account [32]byte
	copy(account[:], randomBytes(t, 32))
	store := keyinforce.New(pool)
	if _, err := store.Current(ctx, account); !errors.Is(err, keyinforce.ErrUnknownProvider) {
		t.Fatalf("Current for an unknown account: %v", err)
	}
	if err := store.Apply(ctx, rotated(t, account, 1, 1)); !errors.Is(err, keyinforce.ErrUnknownProvider) {
		t.Fatalf("Apply for an unknown account: %v", err)
	}
}

// TestMarkUnknownKeepsTheStoredKeyAndFlagsIt: a rotation the chain shows, which cannot be stored, marks the
// provider unknown. The stored key is not changed by the mark.
func TestMarkUnknownKeepsTheStoredKeyAndFlagsIt(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	first := rotated(t, account, 1, 100)
	if err := store.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkUnknown(ctx, account, 1, 100); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Unknown || got.PresentKey != first.PresentKey || got.Rotations != 1 {
		t.Fatalf("after the mark: %+v, want unknown with the stored key at counter 1", got)
	}
}

// TestASuccessfulReadClearsTheUnknownMarkAndRecordsItsTime: once a read is stored, the provider is usable
// again, and the read time is the time of the store.
func TestASuccessfulReadClearsTheUnknownMarkAndRecordsItsTime(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	if err := store.MarkUnknown(ctx, account, 0, 0); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Add(-time.Second)
	if err := store.Apply(ctx, rotated(t, account, 1, 100)); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if got.Unknown {
		t.Fatal("a stored read did not clear the unknown mark")
	}
	if got.CheckedAt.Before(before) {
		t.Fatalf("checked at %v, want the time of the store (after %v)", got.CheckedAt, before)
	}
}

func TestAccountsListsEveryProvider(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	first := insertProvider(t, ctx, pool)
	second := insertProvider(t, ctx, pool)
	accounts, err := keyinforce.New(pool).Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]bool{}
	for _, a := range accounts {
		seen[a] = true
	}
	if len(accounts) != 2 || !seen[first] || !seen[second] {
		t.Fatalf("accounts %d, want both providers", len(accounts))
	}
}
