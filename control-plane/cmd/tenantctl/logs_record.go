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

// logsRecordPath is the submit journal of one workload id: its fields and, once placed, its lease. The name is
// the one earlier versions wrote, so a rerun finds it. It is not the lease record a reader uses (leaseRecordPath).
func logsRecordPath(workloadID string) string {
	return filepath.Clean("logs-record-" + workloadID + ".json")
}

// leaseRecordPath is the lease record of one lease, kept beside the wallet. The first 8 bytes of the genesis are in
// the name, so the same wallet on another chain never finds this lease's record. A reader is given this file.
func leaseRecordPath(walletPath string, lease uint64, genesis [32]byte) string {
	return filepath.Join(filepath.Dir(walletPath), fmt.Sprintf("logs-lease-%x-%d.json", genesis[:8], lease))
}

// writeFileDurable writes a file that is complete or absent after a crash: the bytes are synced, the rename is
// made, and the folder is synced. It is the same discipline as the submit record.
func writeFileDurable(path string, blob []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".durable-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	folder, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer folder.Close()
	return folder.Sync()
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
			return heldLeaseError{lease: have.LeaseID, workload: want.WorkloadID, record: path}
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
	// The record names the scheduled lease, and a rerun trusts it instead of paying again:
	// it is synced to disk before the rename, like every other durable record here.
	if err := writeFileDurable(path, blob); err != nil {
		return fmt.Errorf("write the record %s: %w", path, err)
	}
	return nil
}

// heldLeaseError says the workload already holds a lease: a rerun delivers the saved envelope, or refuses.
type heldLeaseError struct {
	lease    uint64
	workload string
	record   string
}

func (e heldLeaseError) Error() string {
	return fmt.Sprintf("workload %s already has lease %d (record %s): grant its logs with `tenantctl logs-grant --lease %d`; no second lease is paid", e.workload, e.lease, e.record, e.lease)
}
