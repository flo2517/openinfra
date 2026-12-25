package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/tenantcall"
)

// TenantExportFormat names the export file's layout. observe accepts only this
// value.
const TenantExportFormat = "openinfra-tenant-export/4"

// TenantExport is one lease's tenant-request reading at one finalized anchor,
// read from one node. Nothing in it is signed: an observer reads it from a node
// it trusts, and observe names it as "read by the exporter, not checked here".
// Numbers are decimal strings, so no reader parses them differently.
type TenantExport struct {
	Format             string `json:"format"`
	Host               string `json:"host"`
	Genesis            string `json:"genesis"`
	Anchor             string `json:"anchor"`
	AnchorNumber       string `json:"anchor_number"`
	Lease              string `json:"lease"`
	Provider           string `json:"provider"`
	ProviderKeyHistory bool   `json:"provider_key_history"`
	Consumer           string `json:"consumer"`
	Bridge             string `json:"bridge"`
	ResourceHash       string `json:"resource_hash"`
	State              string `json:"state"`
	End                string `json:"end"`
	TerminalBlock      string `json:"terminal_block"`
	// EndReason is which call ended the lease, EndBlock the block of that call
	// (ADR-045 Amendment 10). EndReasonNone: the chain has no reason, and the
	// state does not say that the lease ended. EndReasonNotRecorded: it ended
	// under a runtime that kept none.
	EndReason    string `json:"end_reason"`
	EndBlock     string `json:"end_block"`
	ScheduledAt  string `json:"scheduled_at"`
	Scope        string `json:"scope"`
	Answer       string `json:"answer"`
	AnswerReason string `json:"answer_reason,omitempty"`
	// The lease at the node's finalized head, at the time of the export: an
	// observer uses it to refuse a log cut before the lease ended.
	HeadNumber        string `json:"head"`
	HeadHash          string `json:"head_hash"`
	HeadState         string `json:"head_state"`
	HeadTerminalBlock string `json:"head_terminal_block"`
	HeadEndReason     string `json:"head_end_reason"`
	HeadEndBlock      string `json:"head_end_block"`
}

// The two values of EndReason that name no call.
const (
	EndReasonNone        = "none"
	EndReasonNotRecorded = "not-recorded"
)

// ExportTenantRequested reads leaseID at anchorHash. The anchor must be a
// block the node holds, at or below its finalized head, and the canonical block
// at its height; anything else is refused with an error, and no file is
// written from empty values. bridge is the configured custodial account; the
// zero account is refused: pass bridgeNone when no bridge is configured.
func (c *RPCClient) ExportTenantRequested(ctx context.Context, leaseID uint64, anchorHash string, bridge tenantcall.Account, bridgeNone bool) (TenantExport, error) {
	anchor, err := normalizeHash(anchorHash)
	if err != nil {
		return TenantExport{}, fmt.Errorf("-anchor: %w", err)
	}
	if !bridgeNone && bridge == (tenantcall.Account{}) {
		return TenantExport{}, errors.New("an all-zero bridge is not an account: pass none when no bridge is configured")
	}
	finalized, err := c.FinalizedHead(ctx)
	if err != nil {
		return TenantExport{}, err
	}
	finalizedHeader, err := c.HeaderAt(ctx, finalized)
	if err != nil {
		return TenantExport{}, fmt.Errorf("read the finalized head: %w", err)
	}
	finalizedNumber, err := finalizedHeader.BlockNumber()
	if err != nil {
		return TenantExport{}, err
	}
	header, err := c.HeaderAt(ctx, anchor)
	if err != nil {
		return TenantExport{}, fmt.Errorf("the node does not hold anchor %s (use an archive node or one within its pruning window): %w", anchor, err)
	}
	anchorNumber, err := header.BlockNumber()
	if err != nil {
		return TenantExport{}, err
	}
	if anchorNumber > finalizedNumber {
		return TenantExport{}, fmt.Errorf("anchor %s is at height %d, above the finalized head at %d", anchor, anchorNumber, finalizedNumber)
	}
	canonical, found, err := c.BlockHashAt(ctx, anchorNumber)
	if err != nil {
		return TenantExport{}, err
	}
	if !found || strings.ToLower(canonical) != anchor {
		return TenantExport{}, fmt.Errorf("anchor %s is not the canonical block at height %d", anchor, anchorNumber)
	}
	reading, err := c.ReadTenantRequested(ctx, leaseID, anchor, bridge)
	if err != nil {
		return TenantExport{}, fmt.Errorf("read lease %d at anchor %s: %w", leaseID, anchor, err)
	}
	head := strings.ToLower(finalized)
	headReading, err := c.ReadTenantRequested(ctx, leaseID, head, bridge)
	if err != nil {
		return TenantExport{}, fmt.Errorf("read lease %d at the finalized head %s: %w", leaseID, head, err)
	}
	if headReading.Lease.Provider == (tenantcall.Account{}) || headReading.Lease.ResourceHash == [32]byte{} {
		return TenantExport{}, fmt.Errorf("lease %d has no readable record at the finalized head %s", leaseID, head)
	}
	headTerminal, err := c.terminalBlockAt(ctx, leaseID, head)
	if err != nil {
		return TenantExport{}, err
	}
	if stateName(reading.Lease.State) == "unknown" || stateName(headReading.Lease.State) == "unknown" {
		return TenantExport{}, fmt.Errorf("lease %d has a state this exporter does not know: refusing to write it", leaseID)
	}
	// An empty record (no lease there, or a runtime the reader does not know)
	// would export empty values that look complete; refuse it.
	if reading.Lease.Provider == (tenantcall.Account{}) || reading.Lease.ResourceHash == [32]byte{} {
		return TenantExport{}, fmt.Errorf("lease %d has no readable record at anchor %s (no lease there, or a runtime the reader does not know)", leaseID, anchor)
	}
	genesis, err := c.BlockHash(ctx, 0)
	if err != nil {
		return TenantExport{}, err
	}
	terminal, err := c.terminalBlockAt(ctx, leaseID, anchor)
	if err != nil {
		return TenantExport{}, err
	}
	endReason, endBlock, err := c.leaseEndAt(ctx, leaseID, reading.Lease.State, anchor)
	if err != nil {
		return TenantExport{}, err
	}
	headEndReason, headEndBlock, err := c.leaseEndAt(ctx, leaseID, headReading.Lease.State, head)
	if err != nil {
		return TenantExport{}, err
	}
	rotations, err := c.rotationsAt(ctx, reading.Lease.Provider, anchor)
	if err != nil {
		return TenantExport{}, err
	}
	// A key change after the anchor counts too: the key history is read at the
	// finalized head as well, so a rotation in between is never missed.
	headRotations, err := c.rotationsAt(ctx, reading.Lease.Provider, head)
	if err != nil {
		return TenantExport{}, err
	}
	bridgeText := "none"
	if !bridgeNone {
		bridgeText = "0x" + hex.EncodeToString(bridge[:])
	}
	answer := answerName(reading.Answer)
	reason := ""
	if answer == "not-verified" {
		reason = notVerifiedReason(reading.Lease.State, terminal)
	}
	return TenantExport{
		Format:             TenantExportFormat,
		Host:               hostOnly(c.endpoint),
		Genesis:            strings.ToLower(genesis),
		Anchor:             anchor,
		AnchorNumber:       strconv.FormatUint(anchorNumber, 10),
		Lease:              strconv.FormatUint(leaseID, 10),
		Provider:           "0x" + hex.EncodeToString(reading.Lease.Provider[:]),
		ProviderKeyHistory: rotations > 0 || headRotations > 0,
		Consumer:           "0x" + hex.EncodeToString(reading.Lease.Consumer[:]),
		Bridge:             bridgeText,
		ResourceHash:       "0x" + hex.EncodeToString(reading.Lease.ResourceHash[:]),
		State:              stateName(reading.Lease.State),
		End:                strconv.FormatUint(uint64(reading.Lease.End), 10),
		TerminalBlock:      terminal,
		EndReason:          endReason,
		EndBlock:           endBlock,
		ScheduledAt:        strconv.FormatUint(uint64(reading.ScheduledAt), 10),
		Scope:              scopeName(reading.Scope),
		Answer:             answer,
		AnswerReason:       reason,
		HeadNumber:         strconv.FormatUint(finalizedNumber, 10),
		HeadHash:           head,
		HeadState:          stateName(headReading.Lease.State),
		HeadTerminalBlock:  headTerminal,
		HeadEndReason:      headEndReason,
		HeadEndBlock:       headEndBlock,
	}, nil
}

// normalizeHash returns a 0x-prefixed lower-case 32-byte hash.
func normalizeHash(h string) (string, error) {
	raw := strings.TrimPrefix(strings.TrimPrefix(h, "0x"), "0X")
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 {
		return "", errors.New("must be 32 bytes of hex")
	}
	return "0x" + hex.EncodeToString(b), nil
}

// notVerifiedReason names why the reader could not settle the answer.
func notVerifiedReason(state tenantcall.LeaseState, terminal string) string {
	switch {
	case state != tenantcall.LeaseCompleted:
		return "the lease is not Completed at the anchor"
	case terminal == "none":
		return "the lease is Completed but has no terminal block at the anchor"
	default:
		return "the terminal block does not settle the answer"
	}
}

// hostOnly keeps the host of a node URL: hosted nodes put access keys in the
// path or query, and a file must never carry them.
func hostOnly(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "unknown"
	}
	return u.Host
}

// terminalBlockAt reads TerminalLeaseBlocks[lease] at the anchor. "none" when
// the lease has no terminal block there.
func (c *RPCClient) terminalBlockAt(ctx context.Context, leaseID uint64, anchorHash string) (string, error) {
	raw, found, err := c.Storage(ctx, TerminalLeaseBlocksStorageKey(leaseID), anchorHash)
	if err != nil {
		return "", err
	}
	if !found {
		return "none", nil
	}
	if len(raw) != 4 {
		return "", fmt.Errorf("TerminalLeaseBlocks[%d] is %d bytes, expected 4", leaseID, len(raw))
	}
	return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw)), 10), nil
}

// leaseEndAt reads LeaseEnds[lease] at one block: which call ended the lease,
// and when.
func (c *RPCClient) leaseEndAt(ctx context.Context, leaseID uint64, state tenantcall.LeaseState, hash string) (reason, block string, err error) {
	raw, found, err := c.Storage(ctx, LeaseEndsStorageKey(leaseID), hash)
	if err != nil {
		return "", "", err
	}
	if !found {
		if state == tenantcall.LeaseCompleted || state == tenantcall.LeaseExpired {
			return EndReasonNotRecorded, "none", nil
		}
		return EndReasonNone, "none", nil
	}
	end, err := tenantcall.DecodeLeaseEnd(raw)
	if err != nil {
		return "", "", fmt.Errorf("LeaseEnds[%d]: %w", leaseID, err)
	}
	return end.Reason.String(), strconv.FormatUint(uint64(end.At), 10), nil
}

// rotationsAt reads the keys pallet's Rotations counter for the provider at
// the anchor. A provider with any rotation has key history.
func (c *RPCClient) rotationsAt(ctx context.Context, provider tenantcall.Account, anchorHash string) (uint32, error) {
	key := mapStorageKey("Keys", "Rotations", [32]byte(provider))
	raw, found, err := c.Storage(ctx, key, anchorHash)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, nil
	}
	if len(raw) != 4 {
		return 0, fmt.Errorf("Rotations is %d bytes, expected 4", len(raw))
	}
	return binary.LittleEndian.Uint32(raw), nil
}

func scopeName(s tenantcall.Scope) string {
	switch s {
	case tenantcall.ScopeTenantSigned:
		return "consumer-signed"
	case tenantcall.ScopeCustodial:
		return "custodial"
	default:
		return "not-verified"
	}
}

// answerName: "completed-by-other" means the lease was Completed at the anchor
// by someone other than the consumer. It does not fail the lease.
func answerName(a tenantcall.Answer) string {
	switch a {
	case tenantcall.AnswerHolds:
		return "holds"
	case tenantcall.AnswerFailed:
		return "completed-by-other"
	default:
		return "not-verified"
	}
}

func stateName(s tenantcall.LeaseState) string {
	switch s {
	case tenantcall.LeaseCreated:
		return "created"
	case tenantcall.LeaseActive:
		return "active"
	case tenantcall.LeaseCompleted:
		return "completed"
	case tenantcall.LeaseExpired:
		return "expired"
	case tenantcall.LeaseDisputed:
		return "disputed"
	default:
		return "unknown"
	}
}
