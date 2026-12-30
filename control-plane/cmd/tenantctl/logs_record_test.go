package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheRecordIsWrittenBeforeAndRefusesAnotherRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs-record.json")
	want := logsRecord{WorkloadID: "w1", Salt: "aa", Fingerprint: "f1"}
	if err := recordLogsSubmit(path, want); err != nil {
		t.Fatal(err)
	}
	if err := recordLogsSubmit(path, logsRecord{WorkloadID: "w1", Salt: "aa", Fingerprint: "f2"}); err == nil || !strings.Contains(err.Error(), "before paying") {
		t.Fatalf("another duration under the same id was not refused before paying: %v", err)
	}
	if err := recordLogsSubmit(path, logsRecord{WorkloadID: "w1", Salt: "bb", Fingerprint: "f1"}); err == nil {
		t.Fatal("another salt under the same id was not refused")
	}
	if err := recordLogsSubmit(path, want); err != nil {
		t.Fatalf("the same request before any lease was refused: %v", err)
	}
}

func TestAPlacedRecordRefusesASecondLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs-record.json")
	want := logsRecord{WorkloadID: "w1", Salt: "aa", Fingerprint: "f1"}
	if err := recordLogsSubmit(path, want); err != nil {
		t.Fatal(err)
	}
	if err := markLogsLease(path, 42); err != nil {
		t.Fatal(err)
	}
	err := recordLogsSubmit(path, want)
	if err == nil || !strings.Contains(err.Error(), "lease 42") {
		t.Fatalf("a second lease was not refused: %v", err)
	}
	blob, _ := os.ReadFile(path)
	var rec logsRecord
	if err := json.Unmarshal(blob, &rec); err != nil || rec.LeaseID != 42 {
		t.Fatalf("the lease is not in the record: %+v %v", rec, err)
	}
}

func TestTheFingerprintChangesWithTheDuration(t *testing.T) {
	a, _ := logsFingerprint(map[string]any{"image": "x", "duration": 5000})
	b, _ := logsFingerprint(map[string]any{"image": "x", "duration": 6000})
	if a == "" || a == b {
		t.Fatal("a different duration has the same fingerprint")
	}
}
