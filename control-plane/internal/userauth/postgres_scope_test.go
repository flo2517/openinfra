package userauth_test

import (
	"slices"
	"testing"

	"github.com/openinfra/network/internal/userauth"
)

func TestNewKeysGetNoSubjectsUntilScopedAndWildcardIsListed(t *testing.T) {
	ctx, pool := newTestPool(t)
	repository := userauth.NewPostgresRepository(pool)

	user, err := repository.CreateUser(ctx, "scope-reader")
	if err != nil {
		t.Fatal(err)
	}
	key, err := repository.CreateAPIKey(ctx, user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := repository.Authenticate(ctx, userauth.HashAPIKey(key.Raw))
	if err != nil {
		t.Fatal(err)
	}
	if userauth.ScopeAllows(authenticated.SubjectScope, "WORKLOAD_LIFECYCLE", "w1") {
		t.Fatal("a new key must not read any subject by default")
	}

	if err := repository.SetAPIKeyScope(ctx, key.KeyID, []string{"WORKLOAD_LIFECYCLE:w1"}); err != nil {
		t.Fatal(err)
	}
	authenticated, err = repository.Authenticate(ctx, userauth.HashAPIKey(key.Raw))
	if err != nil {
		t.Fatal(err)
	}
	if !userauth.ScopeAllows(authenticated.SubjectScope, "WORKLOAD_LIFECYCLE", "w1") || userauth.ScopeAllows(authenticated.SubjectScope, "WORKLOAD_LIFECYCLE", "w2") {
		t.Fatalf("the stored scope %v must allow w1 only", authenticated.SubjectScope)
	}

	wildcard, err := repository.CreateAPIKey(ctx, user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.SetAPIKeyScope(ctx, wildcard.KeyID, []string{userauth.WildcardScope}); err != nil {
		t.Fatal(err)
	}
	keys, err := repository.ListWildcardAPIKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].KeyID != wildcard.KeyID || !slices.Equal(keys[0].SubjectScope, []string{userauth.WildcardScope}) {
		t.Fatalf("the wildcard list = %+v, want only the wildcard key", keys)
	}

	if err := repository.RevokeAPIKey(ctx, wildcard.KeyID); err != nil {
		t.Fatal(err)
	}
	keys, err = repository.ListWildcardAPIKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("a revoked wildcard key must leave the list, got %+v", keys)
	}
	if err := repository.SetAPIKeyScope(ctx, wildcard.KeyID, nil); err == nil {
		t.Fatal("setting the scope of a revoked key must fail")
	}
}
