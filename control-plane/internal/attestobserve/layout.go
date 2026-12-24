// Package attestobserve reads one lease's Agent-signed attestation log, the
// PROVIDER_ATTESTED entries of ADR-039 Amendment 3 layout 2, and shows its
// state, with who signed what. It refuses anything it cannot check.
package attestobserve

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/attestlayout"
)

// Payload is a decoded layout 2 payload. Only the fields of its state are set.
type Payload struct {
	State            string // RUNNING or STOPPED
	CommitmentStatus string // RUNNING: "verified" or "not verified"
	ContainerID      string // RUNNING
	SpecCommitment   string // RUNNING, when verified: 64 lowercase hex
	StopReason       string // STOPPED
	Cause            string // NOTICE: ESCROW_EXHAUSTED or LEASE_END
	PlannedStopUnix  uint64 // NOTICE ESCROW_EXHAUSTED: the planned stop, Unix seconds on the Agent's clock
	PlannedStopBlock uint64 // NOTICE LEASE_END: the block at which the lease's term ends
	RefusedReason    string // REFUSED: a code from RefusedReasons
}

// RefusedReasons is the closed list of REFUSED reason codes (ADR-039 Amendment 9).
// A code outside it is not a canonical entry.
var RefusedReasons = map[string]bool{
	"LAYERS_OFF": true, "IMAGE_REFUSED": true, "IMAGE_TOO_LARGE": true, "NO_ROOM": true,
	"DATABASE_REFUSED": true, "SECRET_REFUSED": true, "OTHER": true,
}

// ErrPayload is returned for any payload that is not exactly one layout 2 value.
var ErrPayload = errors.New("attestobserve: payload is not a canonical layout 2 value")

// DecodePayload accepts only the canonical bytes the Agent writes: the keys of
// each state are exact, in the Agent's order, with no spaces or duplicates.
// It is the Go twin of attestation_payload.rs and reads the same vector file.
func DecodePayload(raw []byte) (Payload, error) {
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil {
		return Payload{}, ErrPayload
	}
	var layout json.Number
	if err := json.Unmarshal(fields["layout"], &layout); err != nil || layout.String() != "2" {
		return Payload{}, ErrPayload
	}
	state := unquote(fields["state"])
	var p Payload
	var canonical string
	switch state {
	case "RUNNING":
		p.State = state
		p.CommitmentStatus = unquote(fields["commitment_status"])
		p.ContainerID = unquote(fields["container_id"])
		if !validContainerID(p.ContainerID) {
			return Payload{}, fmt.Errorf("%w: container id", ErrPayload)
		}
		quotedID, _ := json.Marshal(p.ContainerID)
		switch p.CommitmentStatus {
		case "verified":
			p.SpecCommitment = unquote(fields["spec_commitment"])
			if !isLowerHex32(p.SpecCommitment) {
				return Payload{}, fmt.Errorf("%w: spec commitment", ErrPayload)
			}
			canonical = fmt.Sprintf(`{"commitment_status":"verified","container_id":%s,"layout":2,"spec_commitment":"%s","state":"RUNNING"}`, quotedID, p.SpecCommitment)
		case "not verified":
			if _, ok := fields["spec_commitment"]; ok {
				return Payload{}, fmt.Errorf("%w: a not verified commitment carries no spec commitment", ErrPayload)
			}
			canonical = fmt.Sprintf(`{"commitment_status":"not verified","container_id":%s,"layout":2,"state":"RUNNING"}`, quotedID)
		default:
			return Payload{}, fmt.Errorf("%w: commitment status", ErrPayload)
		}
	case "STOPPED":
		p.State = state
		p.StopReason = unquote(fields["stop_reason"])
		if !attestlayout.KnownStopReason(p.StopReason) {
			return Payload{}, fmt.Errorf("%w: stop reason %q is not known", ErrPayload, p.StopReason)
		}
		canonical = fmt.Sprintf(`{"layout":2,"state":"STOPPED","stop_reason":"%s"}`, p.StopReason)
	case "REFUSED":
		// ADR-039 Amendment 9: the Agent refused the lease before it started, for
		// one closed reason. It is a notice, not a lifecycle state, like NOTICE.
		p.State = state
		p.RefusedReason = unquote(fields["reason"])
		if !RefusedReasons[p.RefusedReason] {
			return Payload{}, fmt.Errorf("%w: refused reason %q is not known", ErrPayload, p.RefusedReason)
		}
		if len(fields) != 3 {
			return Payload{}, fmt.Errorf("%w: a REFUSED entry carries its reason and nothing else", ErrPayload)
		}
		canonical = fmt.Sprintf(`{"layout":2,"reason":"%s","state":"REFUSED"}`, p.RefusedReason)
	case "NOTICE":
		// ADR-039 Amendment 5: a stop the Agent has planned. It is not a lifecycle
		// state; the observer reports it beside the lifecycle.
		p.State = state
		p.Cause = unquote(fields["cause"])
		// Each cause has one planned-stop key, and no other.
		var key string
		switch p.Cause {
		case "ESCROW_EXHAUSTED":
			key = "planned_stop_unix"
		case "LEASE_END":
			key = "planned_stop_block"
		default:
			return Payload{}, fmt.Errorf("%w: notice cause %q is not known", ErrPayload, p.Cause)
		}
		planned, ok := fields[key]
		if !ok || len(fields) != 4 {
			return Payload{}, fmt.Errorf("%w: a %s notice carries %s and nothing else", ErrPayload, p.Cause, key)
		}
		value, err := strconv.ParseUint(string(planned), 10, 64)
		if err != nil {
			return Payload{}, fmt.Errorf("%w: planned stop: %v", ErrPayload, err)
		}
		if key == "planned_stop_unix" {
			p.PlannedStopUnix = value
		} else {
			p.PlannedStopBlock = value
		}
		canonical = fmt.Sprintf(`{"cause":"%s","layout":2,"%s":%d,"state":"NOTICE"}`, p.Cause, key, value)
	default:
		return Payload{}, fmt.Errorf("%w: state %q", ErrPayload, state)
	}
	if string(raw) != canonical {
		return Payload{}, ErrPayload
	}
	return p, nil
}

func unquote(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// validContainerID: 1 to 128 letters, digits, `_`, `.`, `:` and `-` (C10).
func validContainerID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == ':' || c == '-':
		default:
			return false
		}
	}
	return true
}

func isLowerHex32(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && strings.ToLower(s) == s
}

// LeaseOf returns the lease id a payload's entry names, for the caller to check.
func LeaseOf(id uint64) string { return strconv.FormatUint(id, 10) }
