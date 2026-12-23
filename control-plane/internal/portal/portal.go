// Package portal rebuilds a Portal's PostgreSQL index from finalized chain
// state and signed event logs (ADR-043 §3 and row K9, issue #339).
//
// A Portal has no authority: this package holds no key, signs nothing, sends
// no transaction and listens on no port. Its index can be dropped at any time
// and rebuilt from the same inputs.
//
// The logs are files: an export, or a copy an independent party kept. A Portal
// cannot fetch entries that only a stopped Control Plane holds.
//
// Each log is given with the lease number its reader noted when the lease was
// scheduled (ADR-039 Amendment 4): a log never chooses its own lease.
package portal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openinfra/network/internal/attestobserve"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/portalindex"
)

// Who signed the log a row comes from.
const (
	SignedByProvider     = "provider"
	SignedByControlPlane = "control-plane"
)

// Errors a caller can tell apart.
var (
	ErrNoLogs        = errors.New("portal: no logs given: an empty rebuild would erase the index")
	ErrLeaseMismatch = errors.New("portal: the log is for another lease")
	ErrWrongProvider = errors.New("portal: the log names another provider than the lease")
	ErrCutLog        = errors.New("portal: the lease completed but the log does not show its end: the log is cut or incomplete")
	ErrWrongChain    = errors.New("portal: the node is on another chain than the expected genesis")
)

// Chain is the finalized chain state a rebuild reads, from a node its operator
// trusts.
type Chain interface {
	LeaseAtFinalizedHead(ctx context.Context, leaseID uint64) (blockchainbridge.HeadLease, error)
	// TenantCalls reads the tenant's own calls for the lease at an anchor.
	TenantCalls(ctx context.Context, leaseID uint64, anchorHash string) (blockchainbridge.TenantExport, error)
}

// Log is one exported log file and the lease it is given for.
type Log struct {
	LeaseID uint64
	Data    []byte
}

// Options are the operator's own inputs. Nothing here comes from a log.
type Options struct {
	// Genesis is the expected genesis hash (0x hex).
	Genesis string
	// ControlPlaneKeys are the keys trusted to sign WORKLOAD_LIFECYCLE logs.
	// Empty refuses every such log. A provider's log needs no key here: the
	// chain names the lease's provider.
	ControlPlaneKeys [][32]byte
}

// Row is the indexed state of one lease. Every field is derived from the
// verified log and finalized chain state, so two Portals given the same inputs
// hold the same rows.
type Row struct {
	LeaseID uint64 `json:"lease_id,string"`
	// SignedBy says whose signatures the row rests on.
	SignedBy string `json:"signed_by"`
	// WorkloadID is the id the log's signer wrote. The chain does not hold it.
	WorkloadID   string `json:"workload_id"`
	ProviderID   string `json:"provider_id"`
	State        string `json:"state"`
	ContainerID  string `json:"container_id"`
	ErrorCode    string `json:"error_code"`
	LeaseState   string `json:"lease_state"`
	StopReason   string `json:"stop_reason"`
	WhoAsked     string `json:"who_asked"`
	Verdict      string `json:"verdict"`
	LastSequence uint64 `json:"last_sequence"`
	LastEventID  string `json:"last_event_id"`
}

// Derive verifies one log against the chain and returns its row. It refuses
// what it cannot trust: a bad signature or hash chain, a signer that is neither
// the lease's provider nor a trusted key, another lease or provider, and a log
// cut before a completed lease ended.
func Derive(ctx context.Context, chain Chain, log Log, options Options) (Row, error) {
	entries, err := portalindex.DecodeLog(log.Data)
	if err != nil {
		return Row{}, err
	}
	if len(entries) == 0 {
		return Row{}, portalindex.ErrEmptyLog
	}
	lease, err := chain.LeaseAtFinalizedHead(ctx, log.LeaseID)
	if err != nil {
		return Row{}, fmt.Errorf("portal: read lease %d: %w", log.LeaseID, err)
	}
	if !strings.EqualFold(lease.Genesis, options.Genesis) {
		return Row{}, ErrWrongChain
	}
	if entries[0].SubjectType == eventlog.SubjectProviderAttested {
		return deriveAttested(ctx, chain, log.LeaseID, lease, entries, options)
	}
	return deriveLifecycle(log.LeaseID, lease, entries, options)
}

// deriveAttested reads a log the lease's provider signed, joined with the
// tenant's calls on chain, by the same rules as cmd/observe.
func deriveAttested(ctx context.Context, chain Chain, leaseID uint64, lease blockchainbridge.HeadLease, entries []eventlog.Entry, options Options) (Row, error) {
	for _, entry := range entries {
		if entry.ChainAnchor == nil || entry.ChainAnchor.LeaseID != leaseID {
			return Row{}, fmt.Errorf("%w: entry %d is not anchored to lease %d", ErrLeaseMismatch, entry.Sequence, leaseID)
		}
	}
	providerID := providerIDOf(lease.Provider)
	workloadID, ok := strings.CutPrefix(string(entries[0].SubjectID), providerID+":")
	if !ok {
		return Row{}, ErrWrongProvider
	}
	anchor := shownEntry(entries).ChainAnchor.BlockHash
	calls, err := chain.TenantCalls(ctx, leaseID, "0x"+hex.EncodeToString(anchor[:]))
	if err != nil {
		return Row{}, fmt.Errorf("portal: read the tenant's calls for lease %d: %w", leaseID, err)
	}
	seen, err := attestobserve.Observe(entries, calls, attestobserve.Options{
		Provider: lease.Provider, Genesis: options.Genesis, Subject: string(entries[0].SubjectID),
	})
	if err != nil {
		return Row{}, err
	}
	return Row{
		LeaseID: leaseID, SignedBy: SignedByProvider, WorkloadID: workloadID, ProviderID: providerID,
		State: seen.State, ContainerID: seen.ContainerID, LeaseState: calls.HeadState,
		StopReason: seen.StopReason, WhoAsked: seen.WhoAsked, Verdict: seen.Verdict,
		LastSequence: seen.LastSequence, LastEventID: strings.TrimPrefix(seen.LastEventID, "0x"),
	}, nil
}

// deriveLifecycle reads a log a trusted Control Plane signed. The chain
// confirms the lease, its provider and that the log is not cut before the end
// of a completed lease. The rest is the Control Plane's word, so such a row is
// never "verified" in the sense of an attested one.
func deriveLifecycle(leaseID uint64, lease blockchainbridge.HeadLease, entries []eventlog.Entry, options Options) (Row, error) {
	view, err := portalindex.Project(entries, options.ControlPlaneKeys)
	if err != nil {
		return Row{}, err
	}
	if view.LeaseID != leaseID {
		return Row{}, fmt.Errorf("%w: it names lease %d, not %d", ErrLeaseMismatch, view.LeaseID, leaseID)
	}
	if view.ProviderID != providerIDOf(lease.Provider) {
		return Row{}, ErrWrongProvider
	}
	if lease.State == "completed" && view.State != "STOPPED" && view.State != "FAILED" {
		return Row{}, ErrCutLog
	}
	return Row{
		LeaseID: leaseID, SignedBy: SignedByControlPlane, WorkloadID: view.WorkloadID, ProviderID: view.ProviderID,
		State: view.State, ContainerID: view.ContainerID, ErrorCode: view.ErrorCode, LeaseState: lease.State,
		Verdict: attestobserve.VerdictNotVerified, LastSequence: view.LastSequence,
		LastEventID: hex.EncodeToString(view.LastEventID[:]),
	}, nil
}

// DeriveAll derives every log, and fails on the first it refuses or on a lease
// given twice.
func DeriveAll(ctx context.Context, chain Chain, logs []Log, options Options) ([]Row, error) {
	if len(logs) == 0 {
		return nil, ErrNoLogs
	}
	rows := make([]Row, 0, len(logs))
	for _, log := range logs {
		if slices.ContainsFunc(rows, func(row Row) bool { return row.LeaseID == log.LeaseID }) {
			return nil, fmt.Errorf("portal: lease %d is given twice", log.LeaseID)
		}
		row, err := Derive(ctx, chain, log, options)
		if err != nil {
			return nil, fmt.Errorf("lease %d: %w", log.LeaseID, err)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// shownEntry is the entry whose anchor the tenant's calls are read at: the
// first STOPPED after the last RUNNING, or the last entry when there is none.
// attestobserve refuses an export for any other anchor.
func shownEntry(entries []eventlog.Entry) eventlog.Entry {
	shown := entries[len(entries)-1]
	for i := len(entries) - 1; i >= 0 && entries[i].EventType != "RUNNING"; i-- {
		if entries[i].EventType == "STOPPED" {
			shown = entries[i]
		}
	}
	return shown
}

// providerIDOf is the join id of a provider's chain account.
func providerIDOf(account [32]byte) string {
	digest := sha256.Sum256(account[:])
	return hex.EncodeToString(digest[:])
}
