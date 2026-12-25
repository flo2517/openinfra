package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"
)

// errSubmitSpecChanged refuses a rerun whose spec differs from the first submit with the same salt. The chain
// would take the new spec as a second request and charge for it, so the rerun stops before anything is paid.
var errSubmitSpecChanged = errors.New("the spec differs from the first submit with this salt: refused before paying (a rerun must keep every flag, the image key included)")

// submitRecord keeps, before a submit pays, the spec hash and the image signature of that submit. The signature
// is randomised, so a rerun must reuse the stored one to build the same spec.
type submitRecord struct {
	Salt           string `json:"salt"`
	SpecHash       string `json:"spec_hash"`
	ImageSignature string `json:"image_signature,omitempty"`
}

// submitRecordPath names the record of a salt in the current folder.
func submitRecordPath(salt []byte) string {
	return "submit-" + hex.EncodeToString(salt) + ".json"
}

// loadSubmitRecord reads a record. A missing file is not an error: the submit is the first one.
func loadSubmitRecord(path string) (submitRecord, bool, error) {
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
	return record, true, nil
}

// saveSubmitRecord writes a record before the submit, owner-only, replacing a file in one step.
func saveSubmitRecord(path string, record submitRecord) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write the submit record: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("save the submit record: %w", err)
	}
	return nil
}

// checkSubmitRecord refuses a spec hash other than the one the record holds.
func checkSubmitRecord(record submitRecord, specHash [32]byte) error {
	if record.SpecHash != hexOf32(specHash) {
		return fmt.Errorf("%w: the record holds %s, this spec is %s", errSubmitSpecChanged, record.SpecHash, hexOf32(specHash))
	}
	return nil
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

// refuseRerunWithoutImageKey refuses a submit without --image-key when its salt already has a record: that record
// came from a submit with the key, so this one would build another spec and pay again.
func refuseRerunWithoutImageKey(path string) error {
	_, err := os.Stat(path)
	if err == nil {
		return fmt.Errorf("%w: this salt was submitted with --image-key: pass the same --image-key", errSubmitSpecChanged)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("read the submit record %s: %w", path, err)
}
