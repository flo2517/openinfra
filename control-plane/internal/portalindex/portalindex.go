// Package portalindex implements the observation half of ADR-043 row K9:
// rebuilding a workload's current state from its signed event log alone,
// with no Control Plane database and no Control Plane process involved.
//
// It is a pure function over verified data. Given the complete, ordered
// WORKLOAD_LIFECYCLE history of one workload (as exported by
// eventlog.PostgresRepository.ExportSubject or fetched from any witness),
// Project:
//
//  1. checks every entry's signature and the hash chain (eventlog.VerifyChain),
//  2. checks that every signer is in the caller-supplied trusted key set, so
//     an event signed by an unauthorized key is rejected even if internally
//     consistent,
//  3. folds the events into a View.
//
// Because the fold is deterministic and depends only on the verified log,
// two independent observers given the same log produce the same View. That
// is the ADR-043 K9 acceptance criterion "two independent Portals expose the
// same state", at the level of this package. The PostgreSQL index a Control
// Plane keeps is an optimization on top of this, not the source of the view.
//
// Scope, stated honestly:
//   - Only full-history replay from sequence 1 is supported here. A
//     snapshot-resumed replay (eventlog.VerifyChainFrom) is follow-up work.
//   - Signer trust is a caller-supplied allowlist. Who is on it (the Control
//     Plane bridge key today, Agent and tenant keys later, per ADR-039 §3) is
//     decided by the caller and is not derived here.
//   - Chain anchors are read for the lease id but not verified against
//     finalized chain state; that needs a chain RPC checker (ADR-039 §5).
//   - The database-rebuild acceptance test (drop the index, rebuild, compare)
//     is in internal/portal, which writes the index.
package portalindex

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/eventlog"
)

// Errors returned by Project. They are sentinel values so callers and
// tests can distinguish a rejected log from a malformed one.
var (
	ErrEmptyLog         = errors.New("portalindex: empty event log")
	ErrWrongSubjectType = errors.New("portalindex: entry is not a WORKLOAD_LIFECYCLE event")
	ErrMixedSubjects    = errors.New("portalindex: entries belong to more than one workload")
	ErrUntrustedSigner  = errors.New("portalindex: event signed by a key outside the trusted set")
	ErrUnknownEventType = errors.New("portalindex: unknown event type")
	ErrMalformedPayload = errors.New("portalindex: malformed event payload")
	ErrSnapshotMismatch = errors.New("portalindex: snapshot does not match its subject")
)

// View is the current state of one workload as observed from its log.
// Field semantics mirror the Control Plane's workload projection
// (internal/workloadapi.Workload), restricted to what the event log records.
type View struct {
	WorkloadID  string `json:"workload_id"`
	State       string `json:"state"`
	ProviderID  string `json:"provider_id,omitempty"`
	LeaseID     uint64 `json:"lease_id,omitempty"` // 0 before a lease exists
	ContainerID string `json:"container_id,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
	// RetryCode is the most recent RETRY:<code> marker. Retries do not
	// change State, so this is informational only.
	RetryCode string `json:"retry_code,omitempty"`
	// LastSequence and LastEventID identify the exact log position the view
	// reflects, so two observers can confirm they agree on the same prefix.
	LastSequence uint64   `json:"last_sequence"`
	LastEventID  [32]byte `json:"last_event_id"`
}

// Project verifies the log and folds it into a View. trustedSigners is the
// set of Ed25519 public keys whose events are accepted; an empty set rejects
// every log.
func Project(entries []eventlog.Entry, trustedSigners [][32]byte) (View, error) {
	if len(entries) == 0 {
		return View{}, ErrEmptyLog
	}
	subject := entries[0].SubjectID
	for _, entry := range entries {
		if entry.SubjectType != eventlog.SubjectWorkloadLifecycle {
			return View{}, ErrWrongSubjectType
		}
		if !bytes.Equal(entry.SubjectID, subject) {
			return View{}, ErrMixedSubjects
		}
		if !isTrusted(entry.SignerPublicKey, trustedSigners) {
			return View{}, fmt.Errorf("%w: sequence %d", ErrUntrustedSigner, entry.Sequence)
		}
	}
	if err := eventlog.VerifyChain(entries); err != nil {
		return View{}, fmt.Errorf("portalindex: %w", err)
	}

	view := View{WorkloadID: string(subject)}
	for _, entry := range entries {
		if err := apply(&view, entry); err != nil {
			return View{}, err
		}
		view.LastSequence = entry.Sequence
		view.LastEventID = entry.EventID
	}
	return view, nil
}

func isTrusted(key [32]byte, trusted [][32]byte) bool {
	for _, candidate := range trusted {
		if candidate == key {
			return true
		}
	}
	return false
}

// apply folds one verified event into view. Event types and payload
// conventions are the ones internal/workloadapi writes (appendEvent call
// sites and workloadSnapshot); any type not listed here is rejected rather
// than ignored, so a newer Control Plane cannot silently produce a log this
// observer misreads.
func apply(view *View, entry eventlog.Entry) error {
	if entry.ChainAnchor != nil {
		view.LeaseID = entry.ChainAnchor.LeaseID
	}
	switch entry.EventType {
	case "NOTICE":
		// A planned stop the Agent signed (ADR-039 Amendment 5): not a lifecycle
		// state, so the view does not change.
	case "SCHEDULING", "LEASED", "STOPPED":
		view.State = entry.EventType
	case "DEPLOYING":
		view.State = entry.EventType
		view.ErrorCode = "" // A failed workload that runs again (ADR-028 §4).
	case "LEASE_PENDING":
		view.State = entry.EventType
		view.ProviderID = string(entry.Payload)
	case "RUNNING":
		view.State = entry.EventType
		view.ErrorCode = ""
		view.ContainerID = string(entry.Payload)
	case "FAILED":
		// Reconcile writes the bare code; MarkFailed writes "code: message".
		// Only the code is state (see workloadSnapshot's doc comment).
		view.State = entry.EventType
		code, _, _ := strings.Cut(string(entry.Payload), ": ")
		view.ErrorCode = code
	case "SNAPSHOT":
		var snapshot struct {
			WorkloadID  string `json:"workload_id"`
			State       string `json:"state"`
			ProviderID  string `json:"provider_id"`
			LeaseID     string `json:"lease_id"`
			ContainerID string `json:"container_id"`
			ErrorCode   string `json:"error_code"`
		}
		if err := json.Unmarshal(entry.Payload, &snapshot); err != nil {
			return fmt.Errorf("%w: sequence %d: %v", ErrMalformedPayload, entry.Sequence, err)
		}
		if snapshot.WorkloadID != view.WorkloadID {
			return fmt.Errorf("%w: sequence %d", ErrSnapshotMismatch, entry.Sequence)
		}
		view.State = snapshot.State
		view.ProviderID = snapshot.ProviderID
		view.ContainerID = snapshot.ContainerID
		view.ErrorCode = snapshot.ErrorCode
		if snapshot.LeaseID != "" {
			leaseID, err := strconv.ParseUint(snapshot.LeaseID, 10, 64)
			if err != nil {
				return fmt.Errorf("%w: sequence %d: lease_id", ErrMalformedPayload, entry.Sequence)
			}
			view.LeaseID = leaseID
		}
	default:
		if code, ok := strings.CutPrefix(entry.EventType, "RETRY:"); ok {
			view.RetryCode = code
			return nil
		}
		// A busy wait is written by workloadapi each time the registrar refuses
		// a submission (NL9): not a lifecycle state, so the view does not change.
		if _, ok := strings.CutPrefix(entry.EventType, "BUSY_WAIT:"); ok {
			return nil
		}
		return fmt.Errorf("%w: %q at sequence %d", ErrUnknownEventType, entry.EventType, entry.Sequence)
	}
	return nil
}

// Fingerprint is a stable hex digest of a View's observable fields, used by
// two observers to compare results without sharing the view itself.
func (v View) Fingerprint() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|%d|%s|%s|%s|%d|%s",
		v.WorkloadID, v.State, v.ProviderID, v.LeaseID, v.ContainerID,
		v.ErrorCode, v.RetryCode, v.LastSequence, hex.EncodeToString(v.LastEventID[:]))
	return b.String()
}
