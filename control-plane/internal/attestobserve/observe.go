package attestobserve

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
)

// Format names observe's output.
const Format = "openinfra-observe-attested/1"

// TenantCallsSource is printed with every tenant-call result: nothing signs the
// export, so the observer reads it from a node it trusts and it is not checked here.
const TenantCallsSource = "read by the exporter, not checked here"

// Options are the observer's own inputs. Nothing here comes from the file.
type Options struct {
	// Provider is the lease's provider key, from the chain (ProviderRegistry),
	// given by the operator.
	Provider [32]byte
	// Genesis is the expected genesis hash (0x hex).
	Genesis string
}

// Signer says who signed one entry.
type Signer struct {
	Sequence  uint64 `json:"sequence"`
	EventType string `json:"event_type"`
	Signer    string `json:"signer"`
	Check     string `json:"check"`
}

// TenantCalls is the export's reading of the tenant's call, as printed.
type TenantCalls struct {
	Source        string `json:"source"`
	Host          string `json:"host"`
	Genesis       string `json:"genesis"`
	Anchor        string `json:"anchor"`
	AnchorNumber  string `json:"anchor_number"`
	State         string `json:"state"`
	TerminalBlock string `json:"terminal_block"`
	Consumer      string `json:"consumer"`
	Scope         string `json:"scope"`
	Answer        string `json:"answer"`
}

// Result is what observe prints for one lease's attested log.
type Result struct {
	Format           string      `json:"format"`
	Statement        string      `json:"statement"`
	Lease            string      `json:"lease"`
	Provider         string      `json:"provider"`
	Entries          int         `json:"entries"`
	LastSequence     uint64      `json:"last_sequence"`
	LastEventID      string      `json:"last_event_id"`
	State            string      `json:"state"`
	ContainerID      string      `json:"container_id,omitempty"`
	CommitmentStatus string      `json:"commitment_status,omitempty"`
	SpecCommitment   string      `json:"spec_commitment,omitempty"`
	StopReason       string      `json:"stop_reason,omitempty"`
	StopAnchor       string      `json:"stop_anchor,omitempty"`
	StopReasonCheck  string      `json:"stop_reason_check,omitempty"`
	CompletedBy      string      `json:"completed_by,omitempty"`
	Signers          []Signer    `json:"signers"`
	TenantCalls      TenantCalls `json:"tenant_calls"`
}

const statement = "The provider signed the entries; nothing signs the tenant-call export. " +
	"Its reading is a node's word, read by the exporter and not checked here."

// Observe checks the attested log against the export and the operator's
// inputs, then reports its state. It refuses what it cannot check: a broken
// chain or signature, a foreign lease, a foreign or non-canonical payload, a
// log cut before the lease ended, and an export for another anchor or lease.
func Observe(entries []eventlog.Entry, export blockchainbridge.TenantExport, opt Options) (Result, error) {
	if len(entries) == 0 {
		return Result{}, errors.New("attestobserve: empty log")
	}
	if opt.Provider == ([32]byte{}) {
		return Result{}, errors.New("attestobserve: an all-zero provider key is not a provider")
	}
	if export.Genesis != strings.ToLower(opt.Genesis) {
		return Result{}, errors.New("attestobserve: the export's genesis is not the expected one")
	}
	providerHex := "0x" + hex.EncodeToString(opt.Provider[:])
	if export.Provider != providerHex {
		return Result{}, errors.New("attestobserve: the export names another provider")
	}
	subject := entries[0].SubjectID
	for _, entry := range entries {
		if entry.SubjectType != eventlog.SubjectProviderAttested {
			return Result{}, errors.New("attestobserve: entry is not a PROVIDER_ATTESTED event")
		}
		if string(entry.SubjectID) != string(subject) {
			return Result{}, errors.New("attestobserve: entries belong to more than one subject")
		}
		if entry.ChainAnchor == nil {
			return Result{}, fmt.Errorf("attestobserve: entry %d names no lease anchor", entry.Sequence)
		}
	}
	if err := eventlog.VerifyChain(entries); err != nil {
		return Result{}, fmt.Errorf("attestobserve: %w", err)
	}
	leaseID := entries[0].ChainAnchor.LeaseID
	for _, entry := range entries {
		if entry.ChainAnchor.LeaseID != leaseID {
			return Result{}, errors.New("attestobserve: entries name more than one lease")
		}
	}
	if export.Lease != strconv.FormatUint(leaseID, 10) {
		return Result{}, errors.New("attestobserve: the export is for another lease")
	}

	result := Result{
		Format:    Format,
		Statement: statement,
		Lease:     export.Lease,
		Provider:  providerHex,
		Entries:   len(entries),
		TenantCalls: TenantCalls{
			Source: TenantCallsSource, Host: export.Host, Genesis: export.Genesis,
			Anchor: export.Anchor, AnchorNumber: export.AnchorNumber, State: export.State,
			TerminalBlock: export.TerminalBlock, Consumer: export.Consumer,
			Scope: export.Scope, Answer: export.Answer,
		},
	}
	last := entries[len(entries)-1]
	result.LastSequence = last.Sequence
	result.LastEventID = "0x" + hex.EncodeToString(last.EventID[:])

	payloads := make([]Payload, len(entries))
	for i, entry := range entries {
		p, err := DecodePayload(entry.Payload)
		if err != nil {
			return Result{}, fmt.Errorf("attestobserve: entry %d: %w", entry.Sequence, err)
		}
		if p.State != entry.EventType {
			return Result{}, fmt.Errorf("attestobserve: entry %d: its state is %s but its event is %s", entry.Sequence, p.State, entry.EventType)
		}
		payloads[i] = p
		check := "provider"
		if entry.SignerPublicKey != opt.Provider {
			if !export.ProviderKeyHistory {
				return Result{}, fmt.Errorf("attestobserve: entry %d is signed by a key that is not the lease's provider", entry.Sequence)
			}
			check = "not verified: the provider has key history"
		}
		result.Signers = append(result.Signers, Signer{
			Sequence: entry.Sequence, EventType: entry.EventType,
			Signer: "0x" + hex.EncodeToString(entry.SignerPublicKey[:]), Check: check,
		})
	}

	// The state is the last entry's. The stop shown is the first STOPPED after
	// the last RUNNING: a late Stop RPC writes a second STOPPED.
	result.State = payloads[len(payloads)-1].State
	lastRunning := -1
	for i, p := range payloads {
		if p.State == "RUNNING" {
			lastRunning = i
		}
	}
	stop := -1
	for i := lastRunning + 1; i < len(payloads); i++ {
		if payloads[i].State == "STOPPED" {
			stop = i
			break
		}
	}
	if lastRunning >= 0 {
		running := payloads[lastRunning]
		result.ContainerID = running.ContainerID
		result.CommitmentStatus = running.CommitmentStatus
		result.SpecCommitment = running.SpecCommitment
	}

	if export.State != "created" && export.State != "active" && stop < 0 {
		return Result{}, errors.New("attestobserve: the log has no STOPPED entry, but the lease is over on chain: the file is cut or incomplete")
	}
	if stop >= 0 {
		stopEntry := entries[stop]
		anchor := "0x" + hex.EncodeToString(stopEntry.ChainAnchor.BlockHash[:])
		if anchor != export.Anchor {
			return Result{}, errors.New("attestobserve: the export is for another anchor than the STOPPED entry's")
		}
		result.StopReason = payloads[stop].StopReason
		result.StopAnchor = anchor
		result.StopReasonCheck = "not verified: no check for this reason in v3.0"
		if result.StopReason == "LEASE_COMPLETED" {
			passes, err := completedAtAnchor(export)
			if err != nil {
				return Result{}, err
			}
			if passes {
				result.StopReasonCheck = "passes: completed at the anchor, terminal block at or before it"
			} else {
				result.StopReasonCheck = "not verified: the lease is not completed at the anchor"
			}
			result.CompletedBy = completedBy(export)
		}
	}
	return result, nil
}

// completedAtAnchor: K9 passes LEASE_COMPLETED when the lease is Completed at
// the anchor and its terminal block is at or before the anchor's number.
func completedAtAnchor(export blockchainbridge.TenantExport) (bool, error) {
	if export.State != "completed" || export.TerminalBlock == "none" {
		return false, nil
	}
	terminal, err := strconv.ParseUint(export.TerminalBlock, 10, 64)
	if err != nil {
		return false, errors.New("attestobserve: the export's terminal block is not a number")
	}
	anchorNumber, err := strconv.ParseUint(export.AnchorNumber, 10, 64)
	if err != nil {
		return false, errors.New("attestobserve: the export's anchor number is not a number")
	}
	return terminal <= anchorNumber, nil
}

// completedBy says who completed the lease, as the export reads the tenant's
// call. It is a separate result from the stop reason.
func completedBy(export blockchainbridge.TenantExport) string {
	switch {
	case export.Answer == "holds" && export.Scope == "consumer-signed":
		return "consumer-signed"
	case export.Scope == "custodial":
		return "custodial"
	case export.Answer == "completed-by-other":
		return "completed-by-other"
	default:
		return "not verified"
	}
}
