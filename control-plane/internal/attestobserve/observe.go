package attestobserve

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/tenantcall"
)

// Format names observe's output.
const Format = "openinfra-observe-attested/4"

// TenantCallsSource is printed with every tenant-call result: nothing signs the
// export, so the observer reads it from a node it trusts and it is not checked here.
const TenantCallsSource = "read by the exporter, not checked here"

// Verdicts. A result is verified only when every check passes; any other
// result lists its reasons. VerdictNeverStarted is its own word: every check
// passes, and the lease never became active.
const (
	VerdictVerified     = "verified"
	VerdictNeverStarted = "never started: the abandonment is verified, the lease never became active"
	VerdictNotVerified  = "not verified"
)

// Limits is what the result cannot establish, printed with every result.
var Limits = []string{
	"later entries may be missing from this file: it shows the log as it was when it was taken",
	"RUNNING anchors are not checked against the chain",
	"the time of the stop is not proved: only that the lease was completed, or its term over, at the anchor",
	"the tenant calls are read by the exporter, not checked here",
	"only the log of the subject given was read: the lease's provider can have signed entries for it under another subject",
	"the detailed log cannot be read elsewhere while the Control Plane that holds it is down",
}

// Options are the observer's own inputs. Nothing here comes from the file.
type Options struct {
	// Provider is the lease's provider account (the chain account, from the
	// ProviderRegistry), given by the operator.
	Provider [32]byte
	// Genesis is the expected genesis hash (0x hex).
	Genesis string
	// Subject is the full PROVIDER_ATTESTED subject id, "<provider id>:<workload id>".
	Subject string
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
	Source            string `json:"source"`
	Host              string `json:"host"`
	Genesis           string `json:"genesis"`
	Anchor            string `json:"anchor"`
	AnchorNumber      string `json:"anchor_number"`
	State             string `json:"state"`
	TerminalBlock     string `json:"terminal_block"`
	Consumer          string `json:"consumer"`
	Scope             string `json:"scope"`
	Answer            string `json:"answer"`
	FinalizedHead     string `json:"finalized_head"`
	FinalizedHeadHash string `json:"finalized_head_hash"`
	HeadState         string `json:"head_state"`
	HeadTerminalBlock string `json:"head_terminal_block"`
	EndReason         string `json:"end_reason"`
	EndBlock          string `json:"end_block"`
	HeadEndReason     string `json:"head_end_reason"`
	HeadEndBlock      string `json:"head_end_block"`
}

// Result is what observe prints for one lease's attested log.
// Notice is a planned stop the Agent signed (ADR-039 Amendment 5). Planned says
// it in words: the Unix time on the Agent's clock for ESCROW_EXHAUSTED, the
// block for LEASE_END. The numbers stay in the other fields.
type Notice struct {
	Sequence         uint64 `json:"sequence"`
	Cause            string `json:"cause"`
	Planned          string `json:"planned"`
	PlannedStopUnix  uint64 `json:"planned_stop_unix,omitempty"`
	PlannedStopBlock uint64 `json:"planned_stop_block,omitempty"`
}

func newNotice(sequence uint64, p Payload) Notice {
	n := Notice{Sequence: sequence, Cause: p.Cause}
	if p.Cause == "LEASE_END" {
		n.PlannedStopBlock = p.PlannedStopBlock
		n.Planned = fmt.Sprintf("the lease's term ends at block %d", p.PlannedStopBlock)
	} else {
		n.PlannedStopUnix = p.PlannedStopUnix
		n.Planned = fmt.Sprintf("planned stop at %s (Unix %d, the Agent's clock)",
			time.Unix(int64(p.PlannedStopUnix), 0).UTC().Format(time.RFC3339), p.PlannedStopUnix)
	}
	return n
}

// Refusal is the Agent's own word that it refused the lease before it started
// (ADR-039 Amendment 9). It names a closed reason, never a path, host or size.
type Refusal struct {
	Sequence uint64 `json:"sequence"`
	Reason   string `json:"reason"`
	Text     string `json:"text"`
}

func refusedText(reason string) string {
	switch reason {
	case "IMAGE_TOO_LARGE":
		return "the image is larger than this provider accepts"
	default:
		return "refused for another reason"
	}
}

type Result struct {
	Format           string      `json:"format"`
	Statement        string      `json:"statement"`
	Verdict          string      `json:"verdict"`
	Reasons          []string    `json:"reasons"`
	AsOf             string      `json:"as_of"`
	Subject          string      `json:"subject"`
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
	LeaseEnd         string      `json:"lease_end"`
	WhoScheduled     string      `json:"who_scheduled"`
	WhoAsked         string      `json:"who_asked"`
	Signers          []Signer    `json:"signers"`
	Notices          []Notice    `json:"notices,omitempty"`
	Refusal          *Refusal    `json:"refusal,omitempty"`
	TenantCalls      TenantCalls `json:"tenant_calls"`
	Limits           []string    `json:"limits"`
}

const statement = "The provider signed the entries; nothing signs the tenant-call export. " +
	"Its reading is a node's word, read by the exporter and not checked here."

// Observe checks the attested log against the export and the operator's
// inputs, then reports its state and one verdict. It refuses (an error) what it
// cannot read: a broken chain or signature, a foreign subject, lease or
// payload, an export for another anchor, a log cut before a completed lease
// ended. It reports (a not-verified verdict with reasons) what it can read but
// cannot pass.
func Observe(entries []eventlog.Entry, export blockchainbridge.TenantExport, opt Options) (Result, error) {
	if len(entries) == 0 {
		return Result{}, errors.New("attestobserve: empty log")
	}
	if opt.Provider == ([32]byte{}) {
		return Result{}, errors.New("attestobserve: an all-zero provider key is not a provider")
	}
	if opt.Subject == "" {
		return Result{}, errors.New("attestobserve: the subject is required")
	}
	if export.Genesis != strings.ToLower(opt.Genesis) {
		return Result{}, errors.New("attestobserve: the export's genesis is not the expected one")
	}
	providerHex := "0x" + hex.EncodeToString(opt.Provider[:])
	if export.Provider != providerHex {
		return Result{}, errors.New("attestobserve: the export names another provider")
	}
	for _, entry := range entries {
		if entry.SubjectType != eventlog.SubjectProviderAttested {
			return Result{}, errors.New("attestobserve: entry is not a PROVIDER_ATTESTED event")
		}
		if string(entry.SubjectID) != opt.Subject {
			return Result{}, fmt.Errorf("attestobserve: entry %d belongs to subject %q, not %q", entry.Sequence, entry.SubjectID, opt.Subject)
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
	if err := checkHead(export); err != nil {
		return Result{}, err
	}
	last := entries[len(entries)-1]

	result := Result{
		Format:    Format,
		Statement: statement,
		AsOf:      fmt.Sprintf("as of block %s", export.HeadNumber),
		Subject:   opt.Subject,
		Lease:     export.Lease,
		Provider:  providerHex,
		Entries:   len(entries),
		Limits:    Limits,
		TenantCalls: TenantCalls{
			Source: TenantCallsSource, Host: export.Host, Genesis: export.Genesis,
			Anchor: export.Anchor, AnchorNumber: export.AnchorNumber, State: export.State,
			TerminalBlock: export.TerminalBlock, Consumer: export.Consumer,
			Scope: export.Scope, Answer: export.Answer,
			FinalizedHead: export.HeadNumber, FinalizedHeadHash: export.HeadHash,
			HeadState: export.HeadState, HeadTerminalBlock: export.HeadTerminalBlock,
			EndReason: export.EndReason, EndBlock: export.EndBlock,
			HeadEndReason: export.HeadEndReason, HeadEndBlock: export.HeadEndBlock,
		},
		LeaseEnd: leaseEnd(export),
	}
	result.LastSequence = last.Sequence
	result.LastEventID = "0x" + hex.EncodeToString(last.EventID[:])

	payloads := make([]Payload, len(entries))
	var reasons []string
	historyReason := false
	for i, entry := range entries {
		// SN10: a provider SNAPSHOT is an entry the chain checks, not a state. It is
		// verified against the entries it names below, and it stays out of the
		// state and stop rules, so its payload is never read as a layout 2 state.
		if entry.SubjectType == eventlog.SubjectProviderAttested && entry.EventType == snapshotEventType {
			if _, err := eventlog.DecodeProviderSnapshotPayload(entry.Payload); err != nil {
				return Result{}, fmt.Errorf("attestobserve: entry %d: %w", entry.Sequence, err)
			}
		} else {
			p, err := DecodePayload(entry.Payload)
			if err != nil {
				return Result{}, fmt.Errorf("attestobserve: entry %d: %w", entry.Sequence, err)
			}
			if p.State != entry.EventType {
				return Result{}, fmt.Errorf("attestobserve: entry %d: its state is %s but its event is %s", entry.Sequence, p.State, entry.EventType)
			}
			payloads[i] = p
			if p.State == "NOTICE" {
				result.Notices = append(result.Notices, newNotice(entry.Sequence, p))
			}
			if p.State == "REFUSED" {
				// The first refusal is the one kept: the Agent writes one per lease.
				if result.Refusal == nil {
					result.Refusal = &Refusal{Sequence: entry.Sequence, Reason: p.RefusedReason, Text: refusedText(p.RefusedReason)}
				}
			}
		}
		check := "provider"
		if export.ProviderKeyHistory {
			// The provider has rotated its key, so no single key can be checked:
			// every entry is unverified, whatever key signed it. The old key is
			// retired and may be the one a thief holds.
			check = "not verified: the provider has key history"
			if !historyReason {
				reasons = append(reasons, "the provider has key history: its entries cannot be checked against one key")
				historyReason = true
			}
		} else if entry.SignerPublicKey != opt.Provider {
			return Result{}, fmt.Errorf("attestobserve: entry %d is signed by a key that is not the lease's provider", entry.Sequence)
		}
		result.Signers = append(result.Signers, Signer{
			Sequence: entry.Sequence, EventType: entry.EventType,
			Signer: "0x" + hex.EncodeToString(entry.SignerPublicKey[:]), Check: check,
		})
	}

	if err := eventlog.VerifyProviderSnapshots(entries); err != nil {
		return Result{}, fmt.Errorf("attestobserve: %w", err)
	}
	// The state is the last lifecycle entry's. A NOTICE is a planned stop, not a state,
	// and a provider snapshot (SN10) is not a state either.
	// The stop shown is the first STOPPED after the last RUNNING: a late Stop RPC writes a second STOPPED.
	stateAt := -1
	for i := len(payloads) - 1; i >= 0; i-- {
		if payloads[i].State == "" {
			continue
		}
		if stateAt < 0 {
			stateAt = i
		}
		if payloads[i].State != "NOTICE" && payloads[i].State != "REFUSED" {
			result.State = payloads[i].State
			break
		}
	}
	if result.State == "" && result.Refusal != nil {
		// A lease refused before it started has no lifecycle entry: the refusal is its state.
		for i, p := range payloads {
			if p.State == "REFUSED" {
				stateAt = i
			}
		}
		result.State = "REFUSED"
	}
	if stateAt < 0 {
		return Result{}, errors.New("attestobserve: the log has no state entry")
	}
	lastRunning := -1
	for i, p := range payloads {
		if p.State != "RUNNING" {
			continue
		}
		lastRunning = i
		// The commitment, when verified, is the lease's own resource hash.
		if p.CommitmentStatus == "verified" && p.SpecCommitment != strings.TrimPrefix(strings.ToLower(export.ResourceHash), "0x") {
			return Result{}, fmt.Errorf("attestobserve: entry %d: its spec commitment is not the lease's resource hash", entries[i].Sequence)
		}
	}
	neverRan := neverStarted(payloads, export, opt.Subject)
	if result.Refusal != nil && lastRunning >= 0 {
		// REFUSED and RUNNING for one lease contradict each other: never verified.
		reasons = append(reasons, "the log has both a REFUSED and a RUNNING entry for this lease: not verified")
	}
	switch {
	case neverRan:
		// The lease never became active, so this log misses no RUNNING entry.
	case result.Refusal != nil:
		// A refusal is the Agent's own word that the lease never started.
		// EN5: the refusal is the provider's word. The chain's fact is shown when they disagree.
		reasons = append(reasons, "the provider says that it refused the lease ("+result.Refusal.Reason+"): it did not start")
		if chainSaysStarted(export) {
			reasons = append(reasons, "but the chain says that the lease started")
		}
	case lastRunning < 0:
		reasons = append(reasons, "the log has no RUNNING entry: the deploy is not attested")
	case payloads[lastRunning].CommitmentStatus != "verified":
		reasons = append(reasons, "the RUNNING entry's commitment is not verified")
	}
	if lastRunning >= 0 && endedBeforeStart(export) {
		reasons = append(reasons, "the log says RUNNING, but the chain says that the lease ended before it started")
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

	// The lease's state at the finalized head decides whether the log is cut.
	overWithoutEntry := stop < 0 && termOverAtHead(export)
	switch export.HeadState {
	case "completed":
		// EN3: a refused lease is closed before it starts, and the Agent writes no STOP for it. A
		// refusal with no RUNNING, on a lease the chain says ended before its start, is complete.
		refusedBeforeStart := result.Refusal != nil && lastRunning < 0 && endedBeforeStart(export)
		if stop < 0 && !overWithoutEntry && !refusedBeforeStart {
			return Result{}, fmt.Errorf("attestobserve: the lease completed by block %s, no later than its term's end, but the log has no STOPPED entry: the file is cut or incomplete", export.HeadNumber)
		}
	case "expired", "disputed":
		// A dispute gets no stop entry. The end of a term gets one from an Agent that knows ADR-039
		// Amendment 7, once it has read that end.
		if stop < 0 {
			reasons = append(reasons, fmt.Sprintf("the lease is %s at block %s and the log has no stop entry for it", export.HeadState, export.HeadNumber))
		}
	}
	// A disputed lease can still end, so it is never final: not verified.
	if export.State == "disputed" || export.HeadState == "disputed" {
		reasons = append(reasons, fmt.Sprintf("the lease is disputed at block %s and can still end: the reading is not final", export.HeadNumber))
	}

	// ADR-039 Amendment 3, point 1: the lease's own scheduling call. It is its
	// own check, so a lease the tenant did not schedule never passes, whatever
	// the log says about its end.
	result.WhoScheduled = whoScheduled(export)
	if result.WhoScheduled != "consumer-signed" {
		reasons = append(reasons, "who scheduled: "+result.WhoScheduled+", not the tenant's own signed call")
	}
	result.WhoAsked = whoAsked(export)
	if stop < 0 {
		// Without a stop, the export is for the log's last entry.
		lastAnchor := "0x" + hex.EncodeToString(entries[stateAt].ChainAnchor.BlockHash[:])
		if lastAnchor != export.Anchor {
			return Result{}, errors.New("attestobserve: the export is for another anchor than the log's last entry")
		}
	}
	if stop >= 0 {
		// A late Stop RPC can add a second STOPPED with another anchor. The
		// export is for the STOPPED entry shown, which is the first after the
		// last RUNNING.
		stopEntry := entries[stop]
		anchor := "0x" + hex.EncodeToString(stopEntry.ChainAnchor.BlockHash[:])
		if anchor != export.Anchor {
			return Result{}, errors.New("attestobserve: the export is for another anchor than the STOPPED entry's")
		}
		result.StopReason = payloads[stop].StopReason
		result.StopAnchor = anchor
		switch result.StopReason {
		case "LEASE_COMPLETED":
			passes, err := completedAtAnchor(export)
			if err != nil {
				return Result{}, err
			}
			if passes {
				result.StopReasonCheck = "passes: completed at the anchor, terminal block at or before it"
			} else {
				result.StopReasonCheck = "not verified: the lease is not completed at the anchor"
				reasons = append(reasons, result.StopReasonCheck)
			}
		case "LEASE_ENDED":
			passes, err := endedAtAnchor(export)
			if err != nil {
				return Result{}, err
			}
			if passes {
				// The limit stands beside the result: it is the one way a false entry passes.
				result.StopReasonCheck = "passes: the lease's term was over at the anchor; this does not prove that the container ran until then"
				// Nobody asks for the end of a term, so this is no reason against the verdict.
				result.WhoAsked = TermEnded
			} else {
				result.StopReasonCheck = "not verified: the lease's term was not over at the anchor, or the lease was completed or never started"
				reasons = append(reasons, result.StopReasonCheck)
			}
		case "ABANDONED", "GOVERNANCE":
			want, asked := tenantcall.EndAbandonedBeforeStart, NotStartedInTime
			passed := "passes: the chain says that the lease had not started in time and was ended by another account than the tenant; this does not say whose fault it was"
			if result.StopReason == "GOVERNANCE" {
				want, asked = tenantcall.EndGovernanceRuling, GovernanceRuled
				passed = "passes: the chain says that a governance ruling ended the lease"
			}
			passes, err := endRecordedAtAnchor(export, want)
			if err != nil {
				return Result{}, err
			}
			if passes {
				result.StopReasonCheck, result.WhoAsked = passed, asked
			} else {
				result.StopReasonCheck = fmt.Sprintf("not verified: %s needs the chain to say %q at the anchor, and it says %q", result.StopReason, want, export.EndReason)
				reasons = append(reasons, result.StopReasonCheck)
			}
		default:
			result.StopReasonCheck = unverifiedStopReason(result.StopReason)
			reasons = append(reasons, result.StopReasonCheck)
		}
		switch result.WhoAsked {
		case "consumer-signed", TermEnded, NotStartedInTime, GovernanceRuled:
		default:
			reasons = append(reasons, "who asked: "+result.WhoAsked+", not the tenant's own signed request")
		}
	} else if overWithoutEntry {
		result.StopReasonCheck = TermEndNotKnown
		reasons = append(reasons, result.StopReasonCheck)
	} else {
		reasons = append(reasons, "the log has no STOPPED entry, so no stop reason is shown")
	}

	result.Reasons = reasons
	result.Verdict = VerdictVerified
	if neverRan {
		result.Verdict = VerdictNeverStarted
	}
	if len(reasons) > 0 {
		result.Verdict = VerdictNotVerified
	}
	return result, nil
}

// unverifiedStopReason says, for a stop reason K9 cannot yet check, why it is not verified. A stop reason the
// provider states is never proof of a fault by itself (#800): PROVIDER_STATEMENT and PROVIDER_FAULT have no chain
// evidence, so they stay not verified whatever the Agent wrote (ADR-039 Amendment 8).
func unverifiedStopReason(reason string) string {
	switch reason {
	case "PROVIDER_STATEMENT", "PROVIDER_FAULT":
		return "not verified: a provider's own statement is never proof of a fault, and no chain evidence exists for " + reason
	default:
		return "not verified: no check for this reason"
	}
}

// completedAtAnchor: K9 passes LEASE_COMPLETED when the lease is Completed at
// the anchor and its terminal block is at or before the anchor's number.
// snapshotEventType is the event type of a provider SNAPSHOT (ADR-039 Amendment 2).
const snapshotEventType = "SNAPSHOT"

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

// endedAtAnchor: K9 passes LEASE_ENDED when the lease's end is at or before the
// anchor's number and the lease started and was not completed (ADR-039 Amendment
// 7, point 6). A completed lease has its own reason, so the two never both pass.
func endedAtAnchor(export blockchainbridge.TenantExport) (bool, error) {
	switch export.State {
	case "active", "expired", "disputed":
	default:
		return false, nil
	}
	end, err := strconv.ParseUint(export.End, 10, 64)
	if err != nil {
		return false, errors.New("attestobserve: the export's lease end is not a number")
	}
	anchorNumber, err := strconv.ParseUint(export.AnchorNumber, 10, 64)
	if err != nil {
		return false, errors.New("attestobserve: the export's anchor number is not a number")
	}
	return end <= anchorNumber, nil
}

// TermEndNotKnown is the reading of a log with no stop entry for a lease whose
// term is over (ADR-028 Amendment 2).
const TermEndNotKnown = "not known: the lease's term is over and the log has no stop entry. " +
	"The Agent writes none when it had not seen the end block before it stopped the workload, for example when it could not read the chain. " +
	"A file whose last entries were removed reads the same, so ask for the log from another copy. " +
	"This proves no fault of the provider or of the tenant, rules none out, and does not say when the workload stopped"

// termOverAtHead: the lease started, and its term is over at the export's
// finalized head. A lease completed at or before its end does not count: its
// stop has its own entry, and a log without it is cut.
func termOverAtHead(export blockchainbridge.TenantExport) bool {
	end, err := strconv.ParseUint(export.End, 10, 64)
	if err != nil {
		return false
	}
	switch export.HeadState {
	case "active", "expired", "disputed":
		head, err := strconv.ParseUint(export.HeadNumber, 10, 64)
		return err == nil && head >= end
	case "completed":
		terminal, err := strconv.ParseUint(export.HeadTerminalBlock, 10, 64)
		return err == nil && terminal > end
	}
	return false
}

// Who asked, when nobody did: the term ended, the lease was abandoned before
// its start, or governance ruled on its dispute.
const (
	TermEnded        = "nobody: the term ended"
	NotStartedInTime = "nobody: the lease did not start in time"
	GovernanceRuled  = "governance: a ruling ended the lease"
)

// endRecordedAtAnchor: the chain names want as the end of the lease, at or
// before the anchor (ADR-039 Amendment 8).
func endRecordedAtAnchor(export blockchainbridge.TenantExport, want tenantcall.EndReason) (bool, error) {
	if export.EndReason != want.String() {
		return false, nil
	}
	end, err := strconv.ParseUint(export.EndBlock, 10, 64)
	if err != nil {
		return false, errors.New("attestobserve: the export's end block is not a number")
	}
	anchorNumber, err := strconv.ParseUint(export.AnchorNumber, 10, 64)
	if err != nil {
		return false, errors.New("attestobserve: the export's anchor number is not a number")
	}
	return end <= anchorNumber, nil
}

// endedBeforeStart: the chain says, by the finalized head, that the lease was
// cancelled or abandoned before its start.
// chainSaysStarted: the chain's own state says the lease was activated (EN5).
func chainSaysStarted(export blockchainbridge.TenantExport) bool {
	switch export.HeadState {
	case "active", "expired", "disputed":
		return true
	}
	return false
}

func endedBeforeStart(export blockchainbridge.TenantExport) bool {
	return export.HeadEndReason == tenantcall.EndCancelledBeforeStart.String() ||
		export.HeadEndReason == tenantcall.EndAbandonedBeforeStart.String()
}

// neverStarted: the chain says that the lease was abandoned before its start,
// the log's only state is ABANDONED (a NOTICE or a RUNNING claims a workload),
// and its subject is the lease's own spec (Amendment 6).
func neverStarted(payloads []Payload, export blockchainbridge.TenantExport, subject string) bool {
	if !strings.HasSuffix(subject, ":"+strings.ToLower(export.ResourceHash)) {
		return false
	}
	for _, p := range payloads {
		if p.State != "" && p.StopReason != "ABANDONED" {
			return false
		}
	}
	ok, err := endRecordedAtAnchor(export, tenantcall.EndAbandonedBeforeStart)
	return err == nil && ok
}

// leaseEnd says which call ended the lease, as the export read it at the
// finalized head. It is printed whatever the log says.
func leaseEnd(export blockchainbridge.TenantExport) string {
	switch export.HeadEndReason {
	case blockchainbridge.EndReasonNone:
		return "none: the chain names no call that ended the lease"
	case blockchainbridge.EndReasonNotRecorded:
		return "not recorded: the lease ended before the chain kept the reason (runtime version 45)"
	default:
		return fmt.Sprintf("%s at block %s", export.HeadEndReason, export.HeadEndBlock)
	}
}

// whoScheduled names who signed the lease's scheduling call, as the export read
// it in the scheduling block: "consumer-signed" is exactly one version 2 call
// signed by the lease's consumer, "custodial" is a version 1 call or the
// configured bridge account, and anything else is "not verified".
func whoScheduled(export blockchainbridge.TenantExport) string {
	switch export.Scope {
	case "consumer-signed", "custodial":
		return export.Scope
	default:
		return "not verified"
	}
}

// whoAsked says who asked for the stop, as the export reads the tenant's call.
// It is a separate result from the stop reason. Only a consumer-signed request
// on a lease completed at the anchor reads as consumer-signed. The request is
// found by its signature, and it can have failed: when the chain recorded why
// the lease ended, only tenant-stopped names the consumer.
func whoAsked(export blockchainbridge.TenantExport) string {
	recorded := export.EndReason != blockchainbridge.EndReasonNone && export.EndReason != blockchainbridge.EndReasonNotRecorded
	switch {
	case export.Answer == "holds" && recorded && export.EndReason != tenantcall.EndTenantStopped.String():
		return "completed-by-other"
	case export.Answer == "completed-by-other":
		return "completed-by-other"
	case export.Answer == "holds" && export.State == "completed" && export.Scope == "consumer-signed":
		return "consumer-signed"
	case export.Answer == "holds" && export.State == "completed" && export.Scope == "custodial":
		return "custodial"
	default:
		return "not verified"
	}
}

// checkHead refuses an export whose head is below its anchor, or whose lease
// is terminal at the anchor but reads another state or terminal block at the
// head: the reading is then from another chain or a stale node. The same holds
// for the reason of its end, which the chain writes once.
func checkHead(export blockchainbridge.TenantExport) error {
	head, err := strconv.ParseUint(export.HeadNumber, 10, 64)
	if err != nil {
		return errors.New("attestobserve: the export's finalized head is not a number")
	}
	anchorNumber, err := strconv.ParseUint(export.AnchorNumber, 10, 64)
	if err != nil {
		return errors.New("attestobserve: the export's anchor number is not a number")
	}
	if head < anchorNumber {
		return fmt.Errorf("attestobserve: the finalized head %d is below the anchor %d", head, anchorNumber)
	}
	if export.EndReason != blockchainbridge.EndReasonNone && (export.HeadEndReason != export.EndReason || export.HeadEndBlock != export.EndBlock) {
		return fmt.Errorf("attestobserve: the lease's end reads %s at block %s at the anchor but %s at block %s at the head", export.EndReason, export.EndBlock, export.HeadEndReason, export.HeadEndBlock)
	}
	if export.EndReason == blockchainbridge.EndReasonNone && export.HeadEndBlock != "none" {
		end, err := strconv.ParseUint(export.HeadEndBlock, 10, 64)
		if err != nil {
			return errors.New("attestobserve: the export's end block at the head is not a number")
		}
		if end <= anchorNumber {
			return fmt.Errorf("attestobserve: the lease ended at block %d, but nothing says so at the anchor %d", end, anchorNumber)
		}
	}
	switch export.State {
	case "completed", "expired":
		if export.HeadState != export.State || export.HeadTerminalBlock != export.TerminalBlock {
			return fmt.Errorf("attestobserve: the lease is %s at the anchor but reads %s with terminal block %s at the head", export.State, export.HeadState, export.HeadTerminalBlock)
		}
	}
	return nil
}

// AbandonedSubject is the subject an abandoned lease's entries are filed under
// (ADR-039 Amendment 6): the provider's subject prefix, then the tenant spec's
// commitment as 0x and lowercase hex. The Agent writes that commitment, read
// from the scheduling record, because an abandoned lease did not start in time, and the Agent does not know why.
// The caller passes the spec the tenant signed, and the entries of this subject
// are the ones to give to Observe.
func AbandonedSubject(providerID string, specBytes []byte) string {
	hash := blockchainbridge.CanonicalSpecHashV2(specBytes)
	return providerID + ":0x" + hex.EncodeToString(hash[:])
}
