package eventlog

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ProviderSnapshotInterval is the default number of entries a provider-attested
// chain takes before it needs a SNAPSHOT (ADR-039 Amendment 2). Producers may
// choose another cadence with SnapshotPolicy; verifiers never read it.
const ProviderSnapshotInterval uint64 = 256

// ErrSnapshotInterval is returned for a snapshot interval below one entry.
var ErrSnapshotInterval = errors.New("eventlog: snapshot interval must be at least 1")

// SnapshotPolicy is a producer's snapshot cadence. It is a setting, not a
// protocol rule: CheckProviderSnapshot accepts a SNAPSHOT whatever interval
// produced it.
type SnapshotPolicy struct {
	Interval uint64
}

// DefaultSnapshotPolicy is the ADR-039 Amendment 2 cadence.
func DefaultSnapshotPolicy() SnapshotPolicy {
	return SnapshotPolicy{Interval: ProviderSnapshotInterval}
}

// NewSnapshotPolicy builds a policy for a configured interval. Zero is refused,
// because it would make every entry due.
func NewSnapshotPolicy(interval uint64) (SnapshotPolicy, error) {
	if interval == 0 {
		return SnapshotPolicy{}, ErrSnapshotInterval
	}
	return SnapshotPolicy{Interval: interval}, nil
}

// Due reports whether the chain needs a snapshot under this policy. It uses a
// subtraction rather than last+Interval, so a sequence near the top of uint64
// cannot wrap around.
func (p SnapshotPolicy) Due(lastSnapshotSequence, latestSequence uint64) bool {
	return latestSequence >= lastSnapshotSequence && latestSequence-lastSnapshotSequence >= p.Interval
}

// providerSnapshotEventType is the event type of a snapshot entry.
const providerSnapshotEventType = "SNAPSHOT"

// ProviderSnapshotPayload is the payload of a provider-attested SNAPSHOT. It
// names the chain head the snapshot covers, and the entry whose lease anchor
// the snapshot reuses, so a verifier knows what that anchor proves.
type ProviderSnapshotPayload struct {
	CoveredSequence uint64 `json:"covered_sequence"`
	CoveredEventID  string `json:"covered_event_id"`
	AnchorSequence  uint64 `json:"anchor_sequence"`
}

var (
	// ErrSnapshotPayload is returned for a payload that is not exactly the
	// ProviderSnapshotPayload shape.
	ErrSnapshotPayload = errors.New("eventlog: provider snapshot payload is malformed")
	// ErrSnapshotCheck is returned when a snapshot does not match the entries it
	// names.
	ErrSnapshotCheck = errors.New("eventlog: provider snapshot does not match the entries it covers")
	// ErrProviderChainPruneBlocked is returned by Prune for the provider-attested
	// class. Pruning those chains waits for the external-witness ack path (EW1).
	ErrProviderChainPruneBlocked = errors.New("eventlog: pruning a provider-attested chain stays blocked until the external-witness ack path (EW1) exists")
)

// EncodeProviderSnapshotPayload returns the canonical JSON payload.
func EncodeProviderSnapshotPayload(payload ProviderSnapshotPayload) ([]byte, error) {
	return json.Marshal(payload)
}

// DecodeProviderSnapshotPayload accepts exactly the ProviderSnapshotPayload
// shape: no unknown fields, one JSON value, a 32-byte hex event id, and an
// anchor sequence that is in the covered range.
func DecodeProviderSnapshotPayload(payload []byte) (ProviderSnapshotPayload, error) {
	var decoded ProviderSnapshotPayload
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return decoded, fmt.Errorf("%w: %v", ErrSnapshotPayload, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return decoded, fmt.Errorf("%w: trailing data after the payload", ErrSnapshotPayload)
	}
	if len(decoded.CoveredEventID) != 64 {
		return decoded, fmt.Errorf("%w: covered_event_id must be 32 bytes of hex", ErrSnapshotPayload)
	}
	if _, err := hex.DecodeString(decoded.CoveredEventID); err != nil {
		return decoded, fmt.Errorf("%w: covered_event_id is not hex", ErrSnapshotPayload)
	}
	if decoded.CoveredSequence == 0 || decoded.AnchorSequence == 0 || decoded.AnchorSequence > decoded.CoveredSequence {
		return decoded, fmt.Errorf("%w: sequences must be positive and the anchor must lie within the covered range", ErrSnapshotPayload)
	}
	return decoded, nil
}

// ProviderSnapshotDue reports whether a provider-attested chain needs a
// snapshot. lastSnapshotSequence is the sequence of its last snapshot (0 for
// none), and latestSequence is the sequence of its newest entry. Only the two
// sequences decide it, so no counter is persisted.
func ProviderSnapshotDue(lastSnapshotSequence, latestSequence uint64) bool {
	return DefaultSnapshotPolicy().Due(lastSnapshotSequence, latestSequence)
}

// CheckProviderSnapshot verifies a provider-attested SNAPSHOT against the
// entries it names. covered must be the entry at payload.CoveredSequence, and
// anchored the entry at payload.AnchorSequence. The snapshot must sit right
// after covered, carry the anchor that anchored carries, and say nothing more.
// The anchor proves that one lease existed at a finalized block. It does not
// prove the whole chain.
func CheckProviderSnapshot(snapshot Entry, payload ProviderSnapshotPayload, covered, anchored Entry) error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrSnapshotCheck, fmt.Sprintf(format, args...))
	}
	switch {
	case snapshot.SubjectType != SubjectProviderAttested || snapshot.EventType != providerSnapshotEventType:
		return fail("the entry is not a PROVIDER_ATTESTED %s", providerSnapshotEventType)
	case payload.CoveredSequence+1 != snapshot.Sequence:
		return fail("the snapshot at sequence %d must cover sequence %d", snapshot.Sequence, snapshot.Sequence-1)
	case covered.Sequence != payload.CoveredSequence:
		return fail("the covered entry is at sequence %d, not %d", covered.Sequence, payload.CoveredSequence)
	case hex.EncodeToString(covered.EventID[:]) != payload.CoveredEventID:
		return fail("covered_event_id does not match the entry at sequence %d", payload.CoveredSequence)
	case snapshot.PrevEventHash != covered.EventID:
		return fail("the snapshot does not chain from the entry it covers")
	case !bytes.Equal(covered.SubjectID, snapshot.SubjectID):
		return fail("the covered entry belongs to another subject")
	case snapshot.ChainAnchor == nil:
		return fail("a snapshot must carry a chain anchor")
	case anchored.Sequence != payload.AnchorSequence || anchored.Sequence > covered.Sequence:
		return fail("the anchor entry at sequence %d is not one the snapshot may reuse", payload.AnchorSequence)
	case anchored.ChainAnchor == nil || *anchored.ChainAnchor != *snapshot.ChainAnchor:
		return fail("the snapshot's anchor is not the anchor of the entry at sequence %d", payload.AnchorSequence)
	}
	return nil
}

// VerifyProviderSnapshots checks every provider-attested SNAPSHOT in a chain
// export against the entries it names. Entries must be the subject's full,
// unpruned chain. Other entries are ignored.
func VerifyProviderSnapshots(entries []Entry) error {
	bySequence := make(map[uint64]Entry, len(entries))
	for _, entry := range entries {
		bySequence[entry.Sequence] = entry
	}
	for _, entry := range entries {
		if entry.SubjectType != SubjectProviderAttested || entry.EventType != providerSnapshotEventType {
			continue
		}
		payload, err := DecodeProviderSnapshotPayload(entry.Payload)
		if err != nil {
			return fmt.Errorf("snapshot at sequence %d: %w", entry.Sequence, err)
		}
		covered, coveredOK := bySequence[payload.CoveredSequence]
		anchored, anchoredOK := bySequence[payload.AnchorSequence]
		if !coveredOK || !anchoredOK {
			return fmt.Errorf("snapshot at sequence %d: %w: the entries it names are not in the export", entry.Sequence, ErrSnapshotCheck)
		}
		if err := CheckProviderSnapshot(entry, payload, covered, anchored); err != nil {
			return fmt.Errorf("snapshot at sequence %d: %w", entry.Sequence, err)
		}
	}
	return nil
}
