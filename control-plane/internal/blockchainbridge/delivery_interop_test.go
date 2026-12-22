package blockchainbridge

// Interop with the Python SDK (sdk/python/tenant_sdk/delivery.py): the storage keys Python derives for
// ProviderRegistry::EncryptionKeys must equal the keys this package builds, as recorded in
// sdk/vectors/delivery-storage-go.json (checked by sdk/python/tests/test_delivery.py).

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEncryptionKeysStorageKeyMatchesTheSharedGoldens(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "delivery-storage-go.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows []struct {
		Provider   string `json:"provider"`
		StorageKey string `json:"storage_key"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(rows) == 0 {
		t.Fatal("the storage-key file has no rows")
	}
	for _, row := range rows {
		providerBytes, err := hex.DecodeString(row.Provider)
		if err != nil || len(providerBytes) != 32 {
			t.Fatalf("provider %q is not 32 bytes of hex", row.Provider)
		}
		var provider [32]byte
		copy(provider[:], providerBytes)
		if got := EncryptionKeysStorageKey(provider); got != row.StorageKey {
			t.Fatalf("EncryptionKeysStorageKey(%s) = %s, the shared golden is %s", row.Provider, got, row.StorageKey)
		}
	}
}

// The ScheduledWorkloads keys the Python sealing wait reads (sdk/python/tenant_sdk/delivery.py) must equal
// MapStorageKey("Scheduling", "ScheduledWorkloads", spec_hash), as recorded in sdk/vectors/scheduling-storage-go.json.
func TestScheduledWorkloadsStorageKeyMatchesTheSharedGoldens(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "scheduling-storage-go.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows []struct {
		SpecHash   string `json:"spec_hash"`
		StorageKey string `json:"storage_key"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(rows) == 0 {
		t.Fatal("the scheduling storage-key file has no rows")
	}
	for _, row := range rows {
		spec, err := hex.DecodeString(row.SpecHash)
		if err != nil || len(spec) != 32 {
			t.Fatalf("spec hash %q is not 32 bytes of hex", row.SpecHash)
		}
		if got := MapStorageKey("Scheduling", "ScheduledWorkloads", spec); got != row.StorageKey {
			t.Fatalf("ScheduledWorkloads key for %s = %s, the shared golden is %s", row.SpecHash, got, row.StorageKey)
		}
	}
}
