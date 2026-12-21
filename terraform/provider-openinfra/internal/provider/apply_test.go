package provider

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// The state model may hold only public values and the wallet path (ADR-062
// §7, "What state may contain"). This test fails if a field that could carry
// a seed, a passphrase or a salt is added to it.
func TestWorkloadModelHoldsNoSecretOrSalt(t *testing.T) {
	forbidden := []string{"passphrase", "seed", "salt", "key", "secret", "password"}
	typ := reflect.TypeOf(workloadModel{})
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("tfsdk")
		for _, word := range forbidden {
			if strings.Contains(tag, word) {
				t.Errorf("state field %q would carry a %s", tag, word)
			}
		}
	}
}

// The salt is derived, so a retry with the same wallet and workload id gets
// the same salt, and nothing about it has to be stored.
func TestDerivedSaltIsReproducibleFromTheKey(t *testing.T) {
	seed := bytes.Repeat([]byte{5}, 32)
	const id = "33333333-3333-4333-8333-333333333333"
	first, err := currentSalt.Salt(seed, [32]byte{1}, id)
	if err != nil {
		t.Fatal(err)
	}
	second, err := currentSalt.Salt(seed, [32]byte{1}, id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) || len(first) != 32 {
		t.Fatal("the salt is not reproducible from the key and workload id")
	}
}

func TestNewWorkloadIDHasTheUUIDShape(t *testing.T) {
	id, err := newWorkloadID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) {
		t.Fatalf("not a uuid v4: %q", id)
	}
}
