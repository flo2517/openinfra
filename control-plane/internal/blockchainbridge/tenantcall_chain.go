package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/openinfra/network/internal/tenantcall"
)

// TerminalLeaseBlocksStorageKey is `pallet_scheduling::TerminalLeaseBlocks[lease_id]`,
// the block a lease reached a terminal state in (u32, little-endian).
func TerminalLeaseBlocksStorageKey(leaseID uint64) string {
	return MapStorageKey("Scheduling", "TerminalLeaseBlocks", u64KeyBytes(leaseID))
}

// LeaseEndsStorageKey is `pallet_lease::LeaseEnds[lease_id]` (ADR-045
// Amendment 10): which call ended the lease, and its block.
func LeaseEndsStorageKey(leaseID uint64) string {
	return MapStorageKey("Lease", "LeaseEnds", u64KeyBytes(leaseID))
}

// scheduledAtOffset is the offset of scheduled_at in pallet-scheduling's
// SchedulingRecord (see scheduledLeaseRecordLen in onchainrelease.go).
const scheduledAtOffset = 32 + 32 + 4 + 8 + 8

// RuntimeVersionAt returns the runtime version at one block, by hash.
func (c *RPCClient) RuntimeVersionAt(ctx context.Context, hash string) (RuntimeVersion, error) {
	var version RuntimeVersion
	if err := c.call(ctx, "state_getRuntimeVersion", []any{hash}, &version); err != nil {
		return RuntimeVersion{}, err
	}
	return version, nil
}

// TenantRequestedReading is what one anchor block says about one lease.
type TenantRequestedReading struct {
	Lease       tenantcall.Lease
	ScheduledAt uint32
	Scope       tenantcall.Scope
	Answer      tenantcall.Answer
}

// ReadTenantRequested reads one lease at one finalized anchor, from a real
// chain. The lease is read at the anchor; the schedule block is found from
// ScheduledLeases[lease].scheduled_at, or from the lease's own start once a
// cancel or an abandonment has removed that record; its runtime row is the version at the
// block's parent; the terminal block is TerminalLeaseBlocks[lease]. An error
// means the chain could not be read, so the caller reports not verified.
//
// The anchor must be canonical and at or below the finalized head; otherwise
// the answer is not verified (the lease would be read on one fork and the
// blocks on another). The verifier needs an archive node: a pruning node keeps
// state for about 256 finalized blocks only, so an older anchor cannot be read.
func (c *RPCClient) ReadTenantRequested(ctx context.Context, leaseID uint64, anchorHash string, bridge tenantcall.Account) (TenantRequestedReading, error) {
	var out TenantRequestedReading
	out.Answer = tenantcall.AnswerNotVerified
	anchor, err := c.HeaderAt(ctx, anchorHash)
	if err != nil {
		return out, err
	}
	anchorNumber, err := anchor.BlockNumber()
	if err != nil {
		return out, err
	}
	finalizedHash, err := c.FinalizedHead(ctx)
	if err != nil {
		return out, err
	}
	finalized, err := c.HeaderAt(ctx, finalizedHash)
	if err != nil {
		return out, err
	}
	finalizedNumber, err := finalized.BlockNumber()
	if err != nil {
		return out, err
	}
	canonical, ok, err := c.BlockHashAt(ctx, anchorNumber)
	if err != nil {
		return out, err
	}
	if anchorNumber > finalizedNumber || !ok || !strings.EqualFold(canonical, anchorHash) {
		return out, nil
	}

	leaseValue, found, err := c.Storage(ctx, leaseStorageKey(leaseID), anchorHash)
	if err != nil {
		return out, err
	}
	if !found {
		return out, fmt.Errorf("no Leases value for lease %d at block %d", leaseID, anchorNumber)
	}
	lease, err := tenantcall.DecodeLease(leaseValue)
	if err != nil {
		return out, err
	}
	out.Lease = lease

	// Schedule: found by ScheduledLeases[lease].scheduled_at. A lease's start is
	// the block that created it, so it names the same block when the record is
	// gone. An id below scheduledLeaseFirstID was never scheduled.
	schedValue, found, err := c.Storage(ctx, ScheduledLeasesStorageKey(leaseID), anchorHash)
	if err != nil {
		return out, err
	}
	scheduledAt := uint32(0)
	if found {
		if len(schedValue) != scheduledAtOffset+4 {
			return out, fmt.Errorf("ScheduledLeases[%d] is %d bytes", leaseID, len(schedValue))
		}
		scheduledAt = binary.LittleEndian.Uint32(schedValue[scheduledAtOffset:])
	} else if leaseID >= scheduledLeaseFirstID {
		scheduledAt = lease.Start
	}
	out.ScheduledAt = scheduledAt

	scheduleHash, ok, err := c.BlockHashAt(ctx, uint64(scheduledAt))
	if err != nil {
		return out, err
	}
	var schedules []tenantcall.ScheduleCall
	if ok && scheduledAt != 0 {
		block, err := c.Block(ctx, scheduleHash)
		if err != nil {
			return out, err
		}
		header, err := c.HeaderAt(ctx, scheduleHash)
		if err != nil {
			return out, err
		}
		// The runtime row is the version at the parent: the block's own state.
		parentVersion, err := c.RuntimeVersionAt(ctx, header.ParentHash)
		if err != nil && !found {
			// An abandoned lease ends long after its scheduling block, whose state
			// a pruning node no longer has. The rest of the reading still counts.
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if err := tenantcall.CheckRuntime(parentVersion.SpecVersion, parentVersion.TransactionVersion); err != nil {
			out.Scope = tenantcall.ScopeNotVerified
			out.Answer = tenantcall.AnswerNotVerified
			return out, nil
		}
		schedules, err = tenantcall.ReadSchedules(parentVersion.SpecVersion, parentVersion.TransactionVersion, rawExtrinsics(block.Extrinsics))
		if err != nil {
			out.Scope = tenantcall.ScopeNotVerified
			out.Answer = tenantcall.AnswerNotVerified
			return out, nil
		}
	}
	out.Scope = tenantcall.ScheduleScope(schedules, lease.ResourceHash, lease.Consumer, bridge)

	// Terminal block: TerminalLeaseBlocks[lease], read at the anchor.
	termValue, found, err := c.Storage(ctx, TerminalLeaseBlocksStorageKey(leaseID), anchorHash)
	if err != nil {
		return out, err
	}
	if !found || len(termValue) != 4 {
		out.Answer = tenantcall.AnswerNotVerified
		return out, nil
	}
	terminal := binary.LittleEndian.Uint32(termValue)
	if uint64(terminal) > anchorNumber {
		out.Answer = tenantcall.AnswerNotVerified
		return out, nil
	}
	termHash, ok, err := c.BlockHashAt(ctx, uint64(terminal))
	if err != nil {
		return out, err
	}
	if !ok {
		out.Answer = tenantcall.AnswerNotVerified
		return out, nil
	}
	termBlock, err := c.Block(ctx, termHash)
	if err != nil {
		return out, err
	}
	// The terminal block's runtime row is the version at its parent, as for the
	// scheduling block: in the block that applies an upgrade the two differ.
	termHeader, err := c.HeaderAt(ctx, termHash)
	if err != nil {
		return out, err
	}
	termVersion, err := c.RuntimeVersionAt(ctx, termHeader.ParentHash)
	if err != nil {
		return out, err
	}
	if err := tenantcall.CheckRuntime(termVersion.SpecVersion, termVersion.TransactionVersion); err != nil {
		out.Answer = tenantcall.AnswerNotVerified
		return out, nil
	}
	exts, err := tenantcall.ReadBlockFor(termVersion.SpecVersion, termVersion.TransactionVersion, lease.Consumer, leaseID, rawExtrinsics(termBlock.Extrinsics))
	if err != nil {
		return out, err
	}
	out.Answer = tenantcall.TenantRequestedAnswer(lease, terminal, uint32(anchorNumber), tenantcall.FindCompletion(exts, lease.Consumer, leaseID))
	return out, nil
}

func rawExtrinsics(hexes []string) [][]byte {
	out := make([][]byte, 0, len(hexes))
	for _, h := range hexes {
		b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
		if err != nil {
			b = []byte{}
		}
		out = append(out, b)
	}
	return out
}
