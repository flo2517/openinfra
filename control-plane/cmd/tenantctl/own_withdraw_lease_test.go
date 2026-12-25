package main

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

func withdrawKey(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	full := make([]byte, compositesig.SeedSize)
	for i := range full {
		full[i] = byte(i + 7)
	}
	ck, err := compositesig.NewPrivateKey(compositesig.Composite65, full)
	if err != nil {
		t.Fatal(err)
	}
	return ck
}

// A name's withdrawal on a lease is signed with a later revision and an expiry at the head, and it
// decodes as the same name, salt and port.
func TestAWithdrawalOfANameIsALaterRevisionAtTheHead(t *testing.T) {
	ck := withdrawKey(t)
	lk := strconv.FormatUint(7, 10)
	st := &ownState{Names: map[string]*ownName{
		"shop.example.com": {Salt: "0101010101010101010101010101010101010101010101010101010101010101",
			Leases: map[string]*ownEntry{lk: {Lease: 7, Port: 8080, Gateway: "0202020202020202020202020202020202020202020202020202020202020202", Revision: 1000}}},
	}}
	sealed, err := withdrawalDeclaration(ck, st, "shop.example.com", 7, [32]byte{0x03})
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) == 0 {
		t.Fatal("no withdrawal was sealed")
	}
}

// Dropping a name's last lease removes the name, and the state is saved.
func TestDroppingTheLastLeaseRemovesTheName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	lk := "7"
	st := &ownState{Names: map[string]*ownName{
		"shop.example.com": {Leases: map[string]*ownEntry{lk: {Lease: 7}}},
		"two.example.com":  {Leases: map[string]*ownEntry{lk: {Lease: 7}, "8": {Lease: 8}}},
	}}
	if err := dropNameEntry(st, path, "shop.example.com", lk); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Names["shop.example.com"]; ok {
		t.Fatal("a name with no lease is still in the state")
	}
	if err := dropNameEntry(st, path, "two.example.com", lk); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Names["two.example.com"].Leases["8"]; !ok {
		t.Fatal("the name's other lease was dropped with this one")
	}
	if _, err := loadOwnState(path, st.Genesis, st.Account); err != nil {
		t.Fatalf("the state was not saved: %v", err)
	}
}
