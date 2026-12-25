package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// logsRecord is kept on disk before a submit with --logs is sent: the workload id, the salt, and a fingerprint
// of the spec and duration. A rerun with the same id and salt must match the fingerprint; the lease is written
// into the record once it exists, so a rerun never pays for a second lease (the lease record).
type logsRecord struct {
	WorkloadID  string `json:"workload_id"`
	Salt        string `json:"salt_hex"`
	Fingerprint string `json:"fingerprint"`
	LeaseID     uint64 `json:"lease_id,omitempty"`
}

// logsRecordPath is where the record of one workload id is kept.
func logsRecordPath(workloadID string) string {
	return filepath.Clean("logs-record-" + workloadID + ".json")
}

// logsFingerprint is the hash of the fields that define the spec and the duration of a submit.
func logsFingerprint(fields any) (string, error) {
	blob, err := json.Marshal(fields)
	if err != nil {
		return "", fmt.Errorf("fingerprint the submit: %w", err)
	}
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:]), nil
}

// recordLogsSubmit checks the record of the workload id before anything is paid, and writes it when the submit
// is new. A record with a lease already refuses the submit: the lease exists, so the logs are granted with
// logs-grant. A record with other fields refuses it: the same id is another request.
func recordLogsSubmit(path string, want logsRecord) error {
	blob, err := os.ReadFile(path)
	if err == nil {
		var have logsRecord
		if err := json.Unmarshal(blob, &have); err != nil {
			return fmt.Errorf("the record %s is not valid: %w", path, err)
		}
		if have.Fingerprint != want.Fingerprint || have.Salt != want.Salt {
			return fmt.Errorf("the record %s is for another spec or duration under this workload id: refused before paying", path)
		}
		if have.LeaseID != 0 {
			return fmt.Errorf("workload %s already has lease %d (record %s): grant its logs with `tenantctl logs-grant --lease %d`; no second lease is paid", want.WorkloadID, have.LeaseID, path, have.LeaseID)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read the record %s: %w", path, err)
	}
	return writeLogsRecord(path, want)
}

// markLogsLease writes the lease into the record once it exists.
func markLogsLease(path string, leaseID uint64) error {
	blob, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read the record %s: %w", path, err)
	}
	var rec logsRecord
	if err := json.Unmarshal(blob, &rec); err != nil {
		return fmt.Errorf("the record %s is not valid: %w", path, err)
	}
	rec.LeaseID = leaseID
	return writeLogsRecord(path, rec)
}

func writeLogsRecord(path string, rec logsRecord) error {
	blob, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode the record: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return fmt.Errorf("write the record %s: %w", path, err)
	}
	return os.Rename(tmp, path)
}
