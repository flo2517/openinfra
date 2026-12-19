package portalindex

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/openinfra/network/internal/compositesig"
	"strings"
	"time"

	"github.com/openinfra/network/internal/eventlog"
)

// logFile is the portable on-disk form of one workload's event log: what an
// observer needs to verify and project a workload with no Portal, no
// database and no network access. Hashes and keys are hex, byte payloads
// are base64, so the file is readable and diffable.
type logFile struct {
	Entries []entryJSON `json:"entries"`
}

type entryJSON struct {
	EventID         string      `json:"event_id"`
	SubjectType     string      `json:"subject_type"`
	SubjectID       string      `json:"subject_id"`
	Sequence        uint64      `json:"sequence"`
	PrevEventHash   string      `json:"prev_event_hash"`
	EventType       string      `json:"event_type"`
	Payload         string      `json:"payload"`
	PayloadHash     string      `json:"payload_hash"`
	ChainAnchor     *anchorJSON `json:"chain_anchor,omitempty"`
	SignerPublicKey string      `json:"signer_public_key"`
	Signature       string      `json:"signature"`
	// CompositeSignature is the optional ADR-050 composite signature (hex),
	// carried through so a log file does not silently lose it. Project
	// verifies the Ed25519 signature only; composite verification is the
	// witness's (eventlog.VerifyChainWith).
	CompositeSignature string    `json:"composite_signature,omitempty"`
	RecordedAt         time.Time `json:"recorded_at"`
}

type anchorJSON struct {
	LeaseID   uint64 `json:"lease_id"`
	BlockHash string `json:"block_hash"`
}

// EncodeLog serialises entries as a log file. It does not verify them: a
// file is only as trustworthy as Project makes it, so verification belongs
// to whoever reads the file.
func EncodeLog(entries []eventlog.Entry) ([]byte, error) {
	file := logFile{Entries: make([]entryJSON, 0, len(entries))}
	for _, entry := range entries {
		item := entryJSON{
			EventID:         hex.EncodeToString(entry.EventID[:]),
			SubjectType:     string(entry.SubjectType),
			SubjectID:       base64.StdEncoding.EncodeToString(entry.SubjectID),
			Sequence:        entry.Sequence,
			PrevEventHash:   hex.EncodeToString(entry.PrevEventHash[:]),
			EventType:       entry.EventType,
			Payload:         base64.StdEncoding.EncodeToString(entry.Payload),
			PayloadHash:     hex.EncodeToString(entry.PayloadHash[:]),
			SignerPublicKey: hex.EncodeToString(entry.SignerPublicKey[:]),
			Signature:       hex.EncodeToString(entry.Signature[:]),
			RecordedAt:      entry.RecordedAt,
		}
		if len(entry.CompositeSignature) > 0 {
			item.CompositeSignature = hex.EncodeToString(entry.CompositeSignature)
		}
		if entry.ChainAnchor != nil {
			item.ChainAnchor = &anchorJSON{
				LeaseID:   entry.ChainAnchor.LeaseID,
				BlockHash: hex.EncodeToString(entry.ChainAnchor.BlockHash[:]),
			}
		}
		file.Entries = append(file.Entries, item)
	}
	return json.MarshalIndent(file, "", "  ")
}

// DecodeLog parses a log file back into entries. Malformed hex, wrong
// lengths or unknown fields are errors; nothing is verified here.
func DecodeLog(data []byte) ([]eventlog.Entry, error) {
	var file logFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("portalindex: decode log file: %w", err)
	}
	entries := make([]eventlog.Entry, 0, len(file.Entries))
	for i, item := range file.Entries {
		entry, err := item.toEntry()
		if err != nil {
			return nil, fmt.Errorf("portalindex: entry %d: %w", i, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (item entryJSON) toEntry() (eventlog.Entry, error) {
	var entry eventlog.Entry
	var err error
	if entry.EventID, err = decodeHash(item.EventID); err != nil {
		return entry, fmt.Errorf("event_id: %w", err)
	}
	if entry.PrevEventHash, err = decodeHash(item.PrevEventHash); err != nil {
		return entry, fmt.Errorf("prev_event_hash: %w", err)
	}
	if entry.PayloadHash, err = decodeHash(item.PayloadHash); err != nil {
		return entry, fmt.Errorf("payload_hash: %w", err)
	}
	if entry.SignerPublicKey, err = decodeHash(item.SignerPublicKey); err != nil {
		return entry, fmt.Errorf("signer_public_key: %w", err)
	}
	signature, err := hex.DecodeString(item.Signature)
	if err != nil || len(signature) != 64 {
		return entry, fmt.Errorf("signature: want 64 hex-encoded bytes")
	}
	copy(entry.Signature[:], signature)
	if item.CompositeSignature != "" {
		composite, err := hex.DecodeString(item.CompositeSignature)
		if err != nil || len(composite) != compositesig.Composite65.SignatureSize() {
			return entry, fmt.Errorf("composite_signature: want %d hex-encoded bytes", compositesig.Composite65.SignatureSize())
		}
		entry.CompositeSignature = composite
	}
	subjectID, err := base64.StdEncoding.DecodeString(item.SubjectID)
	if err != nil {
		return entry, fmt.Errorf("subject_id: %w", err)
	}
	payload, err := base64.StdEncoding.DecodeString(item.Payload)
	if err != nil {
		return entry, fmt.Errorf("payload: %w", err)
	}
	entry.SubjectType = eventlog.SubjectType(item.SubjectType)
	entry.SubjectID = subjectID
	entry.Sequence = item.Sequence
	entry.EventType = item.EventType
	entry.Payload = payload
	entry.RecordedAt = item.RecordedAt
	if item.ChainAnchor != nil {
		blockHash, err := decodeHash(item.ChainAnchor.BlockHash)
		if err != nil {
			return entry, fmt.Errorf("chain_anchor.block_hash: %w", err)
		}
		entry.ChainAnchor = &eventlog.ChainAnchor{LeaseID: item.ChainAnchor.LeaseID, BlockHash: blockHash}
	}
	return entry, nil
}

// ParseTrustedKeys parses a comma-separated list of hex Ed25519 public keys,
// the form an observer is given on the command line. An empty string yields
// an empty set, which rejects every log.
func ParseTrustedKeys(csv string) ([][32]byte, error) {
	var keys [][32]byte
	if strings.TrimSpace(csv) == "" {
		return keys, nil
	}
	for _, part := range strings.Split(csv, ",") {
		key, err := decodeHash(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("portalindex: trusted key %q: %w", part, err)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func decodeHash(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid hex: %w", err)
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("want 32 bytes, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}
