package tenantcall

import "fmt"

// ScheduleVersion reads spec_version from a schedule_workload call. The walk
// follows the call's argument order: workload_id_hash [u8;32], profile u8,
// requirements (u32, u64, u64, all little-endian, no prefix, and from spec 39 a
// u8 GPU count), constraints (compact length + required_zone bytes, u16, bool),
// duration u32, then spec_version u8. Delivery comes after it and is not read.
func ScheduleVersion(spec uint32, call []byte) (uint8, error) {
	if len(call) < 2 || call[0] != PalletScheduling || call[1] != CallScheduleWorkload {
		return 0, fmt.Errorf("%w: not a schedule_workload call", ErrUnknownEnvelope)
	}
	p := 2 + 32 + 1 + (4 + 8 + 8) // pallet, call, hash, profile, requirements
	if spec >= 39 {
		p++ // gpu_count
	}
	if len(call) < p {
		return 0, fmt.Errorf("%w: schedule_workload truncated at requirements", ErrUnknownEnvelope)
	}
	zoneLen, n, err := readCompact(call[p:])
	if err != nil {
		return 0, err
	}
	p += n
	if uint64(len(call)-p) < zoneLen {
		return 0, fmt.Errorf("%w: required_zone truncated", ErrUnknownEnvelope)
	}
	p += int(zoneLen) + 2 + 1 // zone, min_reputation_bps, requires_vm
	p += 4                    // duration
	if len(call) <= p {
		return 0, fmt.Errorf("%w: schedule_workload truncated before spec_version", ErrUnknownEnvelope)
	}
	return call[p], nil
}
