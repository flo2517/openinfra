package tenantclient

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The Go client pins the runtime version it encodes against. The committed
// sdk/metadata/runtime-version.json is read from the metadata by tenant-codegen --version,
// so a runtime bump that is not followed here fails this test.
func TestSupportedVersionMatchesTheCommittedMetadataVersion(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "metadata", "runtime-version.json"))
	if err != nil {
		t.Fatalf("read runtime-version.json: %v", err)
	}
	var committed struct {
		SpecVersion        uint32 `json:"spec_version"`
		TransactionVersion uint32 `json:"transaction_version"`
	}
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatalf("parse runtime-version.json: %v", err)
	}
	if SupportedSpecVersion != committed.SpecVersion {
		t.Errorf("SupportedSpecVersion = %d, the metadata says %d", SupportedSpecVersion, committed.SpecVersion)
	}
	if SupportedTransactionVersion != committed.TransactionVersion {
		t.Errorf("SupportedTransactionVersion = %d, the metadata says %d", SupportedTransactionVersion, committed.TransactionVersion)
	}
}
