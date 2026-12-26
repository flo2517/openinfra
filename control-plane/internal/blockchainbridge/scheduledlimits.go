package blockchainbridge

import (
	"context"
	"encoding/binary"
	"fmt"
)

// FinalizedScheduledLimits reads the CPU, RAM and storage a scheduled lease was reserved with
// (pallet-scheduling::ScheduledLeases, a SchedulingRecord: workload_id_hash(32) + provider(32) + cpu u32 + ram u64
// + storage u64 + scheduled_at u32) at the finalized head. found is false for a lease that was not scheduled on
// chain. The escrow's usage limits must equal these figures, so the command reads them before it sends.
func FinalizedScheduledLimits(ctx context.Context, rpc *RPCClient, leaseID uint64) (OnchainUsageLimits, bool, error) {
	var limits OnchainUsageLimits
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return limits, false, err
	}
	value, found, err := rpc.Storage(ctx, ScheduledLeasesStorageKey(leaseID), head)
	if err != nil || !found {
		return limits, false, err
	}
	limits, err = decodeScheduledLimits(value)
	if err != nil {
		return limits, false, fmt.Errorf("ScheduledLeases[%d]: %w", leaseID, err)
	}
	return limits, true, nil
}

// decodeScheduledLimits reads the reserved CPU, RAM and storage from a SchedulingRecord. The offsets are fixed by
// the runtime's type layout: cpu at 64, ram at 68, storage at 76.
func decodeScheduledLimits(value []byte) (OnchainUsageLimits, error) {
	var limits OnchainUsageLimits
	if len(value) != scheduledLeaseRecordLen {
		return limits, fmt.Errorf("blockchainbridge: record is %d bytes, expected %d", len(value), scheduledLeaseRecordLen)
	}
	limits.CPUMillicores = binary.LittleEndian.Uint32(value[64:68])
	limits.RAMMB = binary.LittleEndian.Uint64(value[68:76])
	limits.StorageGB = binary.LittleEndian.Uint64(value[76:84])
	return limits, nil
}
