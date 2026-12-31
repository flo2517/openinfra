package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantsnapshot"
)

// A failed create erases its key and removes what the upload may have stored,
// and the error says what is left.
func TestFailedSnapshotCreateIsForgotten(t *testing.T) {
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	vault, err := tenantsnapshot.OpenKeyVault(t.TempDir(), root)
	if err != nil {
		t.Fatal(err)
	}
	id := [32]byte{0x71}
	if err := vault.Save(id, [32]byte{0x72}); err != nil {
		t.Fatal(err)
	}
	removed := map[string]bool{}
	remove := func(_ context.Context, name string) error {
		removed[name] = true
		return nil
	}
	createErr := &tenantsnapshot.CreateFailed{SnapshotID: id, Chunks: 70, Err: errors.New("node unavailable")}
	got := forgetFailedCreate(context.Background(), snapshotCreateArgs{vault: vault, remove: remove}, createErr)
	if !errors.Is(got, createErr.Err) {
		t.Fatalf("the upload error must stay in the chain: %v", got)
	}
	if _, err := vault.Load(id); !errors.Is(err, tenantsnapshot.ErrKeyErased) {
		t.Fatalf("the key must be erased: %v", err)
	}
	if len(removed) == 0 {
		t.Fatal("the objects the upload may have stored must be removed")
	}
	if len(removed) == 0 || !strings.Contains(got.Error(), "erased") {
		t.Fatalf("the error must say the key is erased: %v", got)
	}
}

// Errors that are not a failed create pass through unchanged.
func TestForgetLeavesOtherErrorsAlone(t *testing.T) {
	other := errors.New("read the chain genesis")
	if got := forgetFailedCreate(context.Background(), snapshotCreateArgs{}, other); got != other {
		t.Fatalf("an unrelated error must come back as it is: %v", got)
	}
}
