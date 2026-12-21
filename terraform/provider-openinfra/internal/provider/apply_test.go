package provider

import (
	"errors"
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

// Until the salt decision (ADR-062 Q4) is made, Create must refuse before it
// touches the chain. This is the fail-closed default.
func TestSaltIsRefusedUntilDecided(t *testing.T) {
	_, err := currentSalt.Salt(make([]byte, 32), "00000000-0000-4000-8000-000000000000")
	if !errors.Is(err, errSaltDecisionPending) {
		t.Fatalf("salt source is not the pending refusal: %v", err)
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
