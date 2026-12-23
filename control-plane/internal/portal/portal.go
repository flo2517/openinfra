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
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/openinfra/network/internal/attestobserve"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/portalindex"
)

// Who signed the log a row comes from.
const (
	// SignedByProvider: the provider has had one key, and it signed every entry.
	SignedByProvider = "provider"
	// SignedByProviderKeyNotDated: the provider has changed its key. Every entry
	// is signed by one of its keys, past or present, but whether that key was in
	// use at the time is not checked, so such a row is never "verified".
	SignedByProviderKeyNotDated = "provider, by a past or present key, not dated"
	SignedByControlPlane        = "control-plane"
)

// Errors a caller can tell apart.
var (
	ErrNoLogs        = errors.New("portal: no logs given: an empty rebuild would erase the index")
	ErrLeaseMismatch = errors.New("portal: the log is for another lease")
	ErrWrongProvider = errors.New("portal: the log names another provider than the lease")
	ErrWrongSigner   = errors.New("portal: signed by a key that never belonged to the lease's provider")
	ErrUnreadable    = errors.New("portal: a text of the log is not printable UTF-8 or is too long")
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
	WhoScheduled string `json:"who_scheduled"`
	WhoAsked     string `json:"who_asked"`
	Verdict      string `json:"verdict"`
	// Reasons says why the row is not verified. Empty when it is.
	Reasons      []string `json:"reasons"`
	LastSequence uint64   `json:"last_sequence"`
	LastEventID  string   `json:"last_event_id"`
}

// AsOf is a finalized block. An index carries the oldest one its rows were read
// at, so a rebuild from a node that lags can be seen.
type AsOf struct {
	Block uint64 `json:"as_of_block,string"`
	Hash  string `json:"as_of_hash"`
}

// maxText bounds each free text a log's signer wrote.
const maxText = 256

// Derive verifies one log against the chain and returns its row and the
// finalized block it was read at. It refuses
// what it cannot trust: a bad signature or hash chain, a signer that is neither
// the lease's provider nor a trusted key, another lease or provider, and a log
// cut before a completed lease ended.
func Derive(ctx context.Context, chain Chain, log Log, options Options) (Row, AsOf, error) {
	row, asOf, err := derive(ctx, chain, log, options)
	if err != nil {
		return Row{}, AsOf{}, err
	}
	for _, text := range []string{row.WorkloadID, row.ContainerID, row.ErrorCode} {
		if len(text) > maxText || !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return Row{}, AsOf{}, fmt.Errorf("%w: %.80q", ErrUnreadable, text)
		}
	}
	return row, asOf, nil
}

func derive(ctx context.Context, chain Chain, log Log, options Options) (Row, AsOf, error) {
	entries, err := portalindex.DecodeLog(log.Data)
	if err != nil {
		return Row{}, AsOf{}, err
	}
	if len(entries) == 0 {
		return Row{}, AsOf{}, portalindex.ErrEmptyLog
	}
	lease, err := chain.LeaseAtFinalizedHead(ctx, log.LeaseID)
	if err != nil {
		return Row{}, AsOf{}, fmt.Errorf("portal: read lease %d: %w", log.LeaseID, err)
	}
	if !strings.EqualFold(lease.Genesis, options.Genesis) {
		return Row{}, AsOf{}, ErrWrongChain
	}
	if entries[0].SubjectType == eventlog.SubjectProviderAttested {
		return deriveAttested(ctx, chain, log.LeaseID, lease, entries, options)
	}
	row, err := deriveLifecycle(log.LeaseID, lease, entries, options)
	return row, AsOf{Block: lease.Head, Hash: lease.HeadHash}, err
}

// deriveAttested reads a log the lease's provider signed, joined with the
// tenant's calls on chain, by the same rules as cmd/observe.
func deriveAttested(ctx context.Context, chain Chain, leaseID uint64, lease blockchainbridge.HeadLease, entries []eventlog.Entry, options Options) (Row, AsOf, error) {
	for _, entry := range entries {
		if entry.ChainAnchor == nil || entry.ChainAnchor.LeaseID != leaseID {
			return Row{}, AsOf{}, fmt.Errorf("%w: entry %d is not anchored to lease %d", ErrLeaseMismatch, entry.Sequence, leaseID)
		}
	}
	// Observe checks no signer once the provider has changed its key, so the
	// keys are checked here, always.
	for _, entry := range entries {
		if !slices.Contains(lease.ProviderKeys, entry.SignerPublicKey) {
			return Row{}, AsOf{}, fmt.Errorf("%w: entry %d", ErrWrongSigner, entry.Sequence)
		}
	}
	providerID := providerIDOf(lease.Provider)
	workloadID, ok := strings.CutPrefix(string(entries[0].SubjectID), providerID+":")
	if !ok {
		return Row{}, AsOf{}, ErrWrongProvider
	}
	anchor := shownEntry(entries).ChainAnchor.BlockHash
	calls, err := chain.TenantCalls(ctx, leaseID, "0x"+hex.EncodeToString(anchor[:]))
	if err != nil {
		return Row{}, AsOf{}, fmt.Errorf("portal: read the tenant's calls for lease %d: %w", leaseID, err)
	}
	seen, err := attestobserve.Observe(entries, calls, attestobserve.Options{
		Provider: lease.Provider, Genesis: options.Genesis, Subject: string(entries[0].SubjectID),
	})
	if err != nil {
		return Row{}, AsOf{}, err
	}
	signedBy := SignedByProvider
	if len(lease.ProviderKeys) > 1 || calls.ProviderKeyHistory {
		signedBy = SignedByProviderKeyNotDated
	}
	asOf := AsOf{Block: lease.Head, Hash: lease.HeadHash}
	if block, err := strconv.ParseUint(calls.HeadNumber, 10, 64); err != nil {
		return Row{}, AsOf{}, fmt.Errorf("portal: the export's finalized head: %w", err)
	} else if block < asOf.Block {
		asOf = AsOf{Block: block, Hash: calls.HeadHash}
	}
	return Row{
		LeaseID: leaseID, SignedBy: signedBy, WorkloadID: workloadID, ProviderID: providerID,
		State: seen.State, ContainerID: seen.ContainerID, LeaseState: calls.HeadState,
		StopReason: seen.StopReason, WhoScheduled: calls.Scope, WhoAsked: seen.WhoAsked,
		Verdict: seen.Verdict, Reasons: append([]string{}, seen.Reasons...),
		LastSequence: seen.LastSequence, LastEventID: strings.TrimPrefix(seen.LastEventID, "0x"),
	}, asOf, nil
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
		Verdict:      attestobserve.VerdictNotVerified,
		Reasons:      []string{"signed by a Control Plane, not by the provider or the tenant"},
		LastSequence: view.LastSequence,
		LastEventID:  hex.EncodeToString(view.LastEventID[:]),
	}, nil
}

// DeriveAll derives every log. If it refuses any, it returns no row and an error
// that names every refused lease, not only the first.
func DeriveAll(ctx context.Context, chain Chain, logs []Log, options Options) ([]Row, AsOf, error) {
	if len(logs) == 0 {
		return nil, AsOf{}, ErrNoLogs
	}
	rows := make([]Row, 0, len(logs))
	given := make(map[uint64]bool, len(logs))
	var oldest AsOf
	var refused []error
	for _, log := range logs {
		if given[log.LeaseID] {
			refused = append(refused, fmt.Errorf("lease %d: given twice", log.LeaseID))
			continue
		}
		given[log.LeaseID] = true
		row, asOf, err := Derive(ctx, chain, log, options)
		if errors.Is(err, ErrWrongChain) || ctx.Err() != nil {
			return nil, AsOf{}, errors.Join(err, ctx.Err())
		}
		if err != nil {
			refused = append(refused, fmt.Errorf("lease %d: %w", log.LeaseID, err))
			continue
		}
		if len(rows) == 0 || asOf.Block < oldest.Block {
			oldest = asOf
		}
		rows = append(rows, row)
	}
	if len(refused) > 0 {
		return nil, AsOf{}, errors.Join(refused...)
	}
	return rows, oldest, nil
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
