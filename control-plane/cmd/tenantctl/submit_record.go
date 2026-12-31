package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/openinfra/network/pkg/tenantclient"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"
)

// errSubmitSpecChanged refuses a rerun whose spec differs from the first submit with the same salt. The chain
// would take the new spec as a second request and charge for it, so the rerun stops before anything is paid.
var errSubmitSpecChanged = errors.New("the spec differs from the first submit with this salt: refused before paying (nothing was paid for this run; run again with every flag of the first submit)")

// submitRecord keeps, before a submit pays, the spec hash and the image signature of that submit. The signature
// is randomised, so a rerun must reuse the stored one to build the same spec.
type submitRecord struct {
	Salt           string `json:"salt"`
	SpecHash       string `json:"spec_hash"`
	ImageSignature string `json:"image_signature,omitempty"`
	// WorkloadID is the id the submit was made with. A rerun with the same id finds the record whatever the
	// key that made the salt (resolveSubmitSalt). Records written before it have no id and are found by salt only.
	WorkloadID string `json:"workload_id,omitempty"`
}

// resolveSubmitSalt returns the salt a submit uses. An explicit salt is used as given. Otherwise the salt is
// derived from the wallet key, the genesis and the workload id. A key rotation changes the derived salt, so a
// rerun with the same --workload-id would build another spec and the chain would take it as a second order. When
// a record of that id sits beside the wallet, its salt is used instead: the rerun is then the same request, and
// the record's spec check refuses a rerun whose spec differs. Records of two salts under one id are refused.
func resolveSubmitSalt(explicit, seed []byte, genesis [32]byte, workload string, idGiven bool, walletPath string, keyChanged bool, notice io.Writer) ([]byte, error) {
	if explicit != nil && !idGiven {
		return explicit, nil
	}
	if explicit != nil {
		// An explicit salt with an id is still checked against the records of that id beside the wallet: a
		// salt that is not one of them would make a second order for the same id.
		resolved, err := filepath.EvalSymlinks(walletPath)
		if err != nil {
			return nil, fmt.Errorf("resolve the wallet path: %w", err)
		}
		salts, err := submitRecordSalts(filepath.Dir(resolved), workload)
		if err != nil {
			return nil, err
		}
		if len(salts) == 0 {
			return explicit, nil
		}
		for _, salt := range salts {
			if bytes.Equal(salt, explicit) {
				return explicit, nil
			}
		}
		return nil, fmt.Errorf("--workload-id %s has submit records under another salt, and none under the --salt-hex given: refused before paying (nothing was paid by this run). Run again with the salt of that order, or with another --workload-id", workload)
	}
	derived, err := tenantclient.DeriveSpecSalt(seed, genesis, workload)
	if err != nil {
		return nil, err
	}
	if !idGiven {
		return derived, nil
	}
	resolved, err := filepath.EvalSymlinks(walletPath)
	if err != nil {
		return nil, fmt.Errorf("resolve the wallet path: %w", err)
	}
	found, ok, err := findSubmitRecordSalt(filepath.Dir(resolved), workload)
	if err != nil {
		return nil, err
	}
	if ok {
		if !bytes.Equal(found, derived) {
			fmt.Fprintln(notice, "notice: an earlier submit with this --workload-id was made with another key. Its salt is used, so the spec is the same and nothing is paid twice.")
		}
		return found, nil
	}
	if keyChanged {
		fmt.Fprintln(notice, "warning: this key acts for an account rotated since the key was made, and no submit record of this --workload-id sits beside the wallet. An earlier order with this id may exist under another salt, made from another folder. If one does, run again with that order's --salt-hex; otherwise this is a new order.")
	}
	return derived, nil
}

// submitRecordSalts returns the distinct salts of the submit records in dir that hold workloadID. It returns none
// when no record holds the id.
func submitRecordSalts(dir, workloadID string) ([][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read the wallet folder for submit records: %w", err)
	}
	var salts [][]byte
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.Contains(name, ".submit-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read the submit record %s: %w", name, err)
		}
		var record submitRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			return nil, fmt.Errorf("the submit record %s is not valid: %w", name, err)
		}
		if record.WorkloadID != workloadID {
			continue
		}
		recordSalt, err := hex.DecodeString(record.Salt)
		if err != nil || len(recordSalt) != tenantclient.SaltLen {
			return nil, fmt.Errorf("the submit record %s holds no valid salt", name)
		}
		known := false
		for _, salt := range salts {
			if bytes.Equal(salt, recordSalt) {
				known = true
				break
			}
		}
		if !known {
			salts = append(salts, recordSalt)
		}
	}
	return salts, nil
}

// findSubmitRecordSalt looks in dir for the submit records that hold workloadID. It returns their salt, or none when
// no record holds the id. Two different salts under one id are an error: the caller cannot tell which order it is.
func findSubmitRecordSalt(dir, workloadID string) ([]byte, bool, error) {
	salts, err := submitRecordSalts(dir, workloadID)
	if err != nil {
		return nil, false, err
	}
	switch len(salts) {
	case 0:
		return nil, false, nil
	case 1:
		return salts[0], true, nil
	default:
		return nil, false, fmt.Errorf("two submit records of --workload-id %s hold different salts: refused before paying (nothing was paid by this run)", workloadID)
	}
}

// checkGroupRecords compares each replica of a group with its record beside the wallet, and refuses a changed spec. It
// returns the records that do not exist yet, by path.
func checkGroupRecords(walletPath string, ids []string, salts [][]byte, hashes [][32]byte) (map[string]submitRecord, error) {
	missing := map[string]submitRecord{}
	for i, id := range ids {
		path := submitRecordPath(walletPath, salts[i])
		stored, found, err := loadSubmitRecord(path, salts[i])
		if err != nil {
			return nil, err
		}
		if !found {
			missing[path] = submitRecord{Salt: hex.EncodeToString(salts[i]), SpecHash: hexOf32(hashes[i]), WorkloadID: id}
			continue
		}
		if err := checkSubmitRecord(stored, hashes[i]); err != nil {
			return nil, fmt.Errorf("replica %d (workload %s): %w", i, id, err)
		}
	}
	return missing, nil
}

// submitRecordPath places the record beside the wallet, whatever the folder the command runs from. Its name
// holds sha256 of the salt, not the salt, which is what hides the spec behind the public hash.
func submitRecordPath(walletPath string, salt []byte) string {
	digest := sha256.Sum256(salt)
	return walletPath + ".submit-" + hex.EncodeToString(digest[:]) + ".json"
}

// loadSubmitRecord reads a record and checks that it belongs to this salt. A missing file is not an error:
// the submit is the first one.
func loadSubmitRecord(path string, salt []byte) (submitRecord, bool, error) {
	var record submitRecord
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return record, false, nil
	}
	if err != nil {
		return record, false, fmt.Errorf("read the submit record %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		return record, false, fmt.Errorf("the submit record %s is not valid: %w", path, err)
	}
	if record.Salt != hex.EncodeToString(salt) {
		return record, false, fmt.Errorf("the submit record %s belongs to another salt", path)
	}
	return record, true, nil
}

// publishSubmitRecord saves a record before the submit pays, durably. It is written to a temporary file, synced,
// then linked to its name: the link fails when the name exists, so of two runs at once only one publishes. It
// reports false when another run published first.
func publishSubmitRecord(path string, record submitRecord) (bool, error) {
	raw, err := json.Marshal(record)
	if err != nil {
		return false, err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".submit-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create the submit record: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("write the submit record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("sync the submit record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close the submit record: %w", err)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("publish the submit record: %w", err)
	}
	folder, err := os.Open(dir)
	if err != nil {
		return false, fmt.Errorf("open the folder of the submit record: %w", err)
	}
	defer folder.Close()
	if err := folder.Sync(); err != nil {
		return false, fmt.Errorf("sync the folder of the submit record: %w", err)
	}
	return true, nil
}

// checkSubmitRecord refuses a spec hash other than the one the record holds.
func checkSubmitRecord(record submitRecord, specHash [32]byte) error {
	if record.SpecHash != hexOf32(specHash) {
		return fmt.Errorf("%w: the record holds %s, this spec is %s", errSubmitSpecChanged, record.SpecHash, hexOf32(specHash))
	}
	return nil
}

// refuseRerunWithoutImageKey refuses a submit without --image-key when its salt has a record that holds an image
// signature: that record came from a submit with the key, so this one would build another spec and pay again. A
// record of a --logs submit holds no signature and goes on. Only an absent record goes on; a read error or a
// record that does not parse refuses too.
func refuseRerunWithoutImageKey(path string, imageKeyGiven bool) error {
	if imageKeyGiven {
		return nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the submit record %s: %w", path, err)
	}
	var record submitRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return fmt.Errorf("the submit record %s is not valid: %w", path, err)
	}
	if record.ImageSignature == "" {
		return nil
	}
	return fmt.Errorf("%w: this salt was submitted with --image-key: pass the same --image-key", errSubmitSpecChanged)
}

// encodeImageSignature and decodeImageSignature move the public signature bytes through the record.
func encodeImageSignature(signature *agentv1.ImageSignature) (string, error) {
	raw, err := proto.Marshal(signature)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func decodeImageSignature(encoded string) (*agentv1.ImageSignature, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("the stored image signature is not base64: %w", err)
	}
	var signature agentv1.ImageSignature
	if err := proto.Unmarshal(raw, &signature); err != nil {
		return nil, fmt.Errorf("the stored image signature is not valid: %w", err)
	}
	return &signature, nil
}

func hexOf32(value [32]byte) string {
	return hex.EncodeToString(value[:])
}
