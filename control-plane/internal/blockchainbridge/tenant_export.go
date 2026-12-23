package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"

	"github.com/openinfra/network/internal/tenantcall"
)

// TenantExportFormat names the export file's layout. observe accepts only this
// value.
const TenantExportFormat = "openinfra-tenant-export/2"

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
	ScheduledAt        string `json:"scheduled_at"`
	Scope              string `json:"scope"`
	Answer             string `json:"answer"`
}

// ExportTenantRequested reads leaseID at anchorHash, which must be finalized
// and held by the node. bridge is the configured custodial account; the zero
// account means none was configured.
func (c *RPCClient) ExportTenantRequested(ctx context.Context, leaseID uint64, anchorHash string, bridge tenantcall.Account, bridgeNone bool) (TenantExport, error) {
	header, err := c.HeaderAt(ctx, anchorHash)
	if err != nil {
		return TenantExport{}, fmt.Errorf("the node does not hold anchor %s (use an archive node or one within its pruning window): %w", anchorHash, err)
	}
	anchorNumber, err := header.BlockNumber()
	if err != nil {
		return TenantExport{}, err
	}
	reading, err := c.ReadTenantRequested(ctx, leaseID, anchorHash, bridge)
	if err != nil {
		return TenantExport{}, fmt.Errorf("the node does not hold the state at anchor %s: %w", anchorHash, err)
	}
	genesis, err := c.BlockHash(ctx, 0)
	if err != nil {
		return TenantExport{}, err
	}
	terminal, err := c.terminalBlockAt(ctx, leaseID, anchorHash)
	if err != nil {
		return TenantExport{}, err
	}
	rotations, err := c.rotationsAt(ctx, reading.Lease.Provider, anchorHash)
	if err != nil {
		return TenantExport{}, err
	}
	bridgeText := "none"
	if !bridgeNone {
		bridgeText = hex.EncodeToString(bridge[:])
	}
	return TenantExport{
		Format:             TenantExportFormat,
		Host:               hostOnly(c.endpoint),
		Genesis:            genesis,
		Anchor:             anchorHash,
		AnchorNumber:       strconv.FormatUint(anchorNumber, 10),
		Lease:              strconv.FormatUint(leaseID, 10),
		Provider:           hex.EncodeToString(reading.Lease.Provider[:]),
		ProviderKeyHistory: rotations > 0,
		Consumer:           hex.EncodeToString(reading.Lease.Consumer[:]),
		Bridge:             bridgeText,
		ResourceHash:       hex.EncodeToString(reading.Lease.ResourceHash[:]),
		State:              stateName(reading.Lease.State),
		End:                strconv.FormatUint(uint64(reading.Lease.End), 10),
		TerminalBlock:      terminal,
		ScheduledAt:        strconv.FormatUint(uint64(reading.ScheduledAt), 10),
		Scope:              scopeName(reading.Scope),
		Answer:             answerName(reading.Answer),
	}, nil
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
	if !found || len(raw) != 4 {
		return "none", nil
	}
	return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw)), 10), nil
}

// rotationsAt reads the keys pallet's Rotations counter for the provider at
// the anchor. A provider with any rotation has key history.
func (c *RPCClient) rotationsAt(ctx context.Context, provider tenantcall.Account, anchorHash string) (uint32, error) {
	key := mapStorageKey("Keys", "Rotations", [32]byte(provider))
	raw, found, err := c.Storage(ctx, key, anchorHash)
	if err != nil {
		return 0, err
	}
	if !found || len(raw) != 4 {
		return 0, nil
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
