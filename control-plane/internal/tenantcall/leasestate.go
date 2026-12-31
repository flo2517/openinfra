package tenantcall

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// KnownRuntime is the runtime version whose layouts this reader decodes. A
// reader that meets another version refuses, instead of misreading it
// (ADR-039 Amendment 3, K9). The values are those of
// sdk/metadata/runtime-version.json; a new runtime adds a row and a test.
type KnownRuntime struct {
	Spec uint32
	Tx   uint32
}

// SupportedRuntimes lists the versions whose lease layouts are checked.
// Each row is a separate runtime. Spec 29 and tx 18 is the runtime the
// committed fixtures were generated from; spec 32 and tx 21 is main after #721.
var SupportedRuntimes = []KnownRuntime{{Spec: 29, Tx: 18}, {Spec: 32, Tx: 21}, {Spec: 33, Tx: 21}, {Spec: 34, Tx: 22}, {Spec: 35, Tx: 22}, {Spec: 36, Tx: 23}, {Spec: 37, Tx: 24}, {Spec: 38, Tx: 25}, {Spec: 39, Tx: 26}, {Spec: 40, Tx: 26}, {Spec: 41, Tx: 26}, {Spec: 42, Tx: 27}, {Spec: 43, Tx: 27}, {Spec: 44, Tx: 28}, {Spec: 45, Tx: 29}, {Spec: 46, Tx: 29}, {Spec: 47, Tx: 29}, {Spec: 48, Tx: 29}, {Spec: 49, Tx: 30}, {Spec: 50, Tx: 31}}

// ErrUnknownRuntime is returned for a runtime version this reader does not know.
var ErrUnknownRuntime = errors.New("tenantcall: unknown runtime version refused")

// CheckRuntime refuses a runtime version that is not in SupportedRuntimes.
func CheckRuntime(spec, tx uint32) error {
	for _, k := range SupportedRuntimes {
		if k.Spec == spec && k.Tx == tx {
			return nil
		}
	}
	return fmt.Errorf("%w: spec %d tx %d", ErrUnknownRuntime, spec, tx)
}

// LeaseState is pallet-lease's LeaseState, by its SCALE index.
type LeaseState uint8

const (
	LeaseCreated   LeaseState = 0
	LeaseActive    LeaseState = 1
	LeaseCompleted LeaseState = 2
	LeaseExpired   LeaseState = 3
	LeaseDisputed  LeaseState = 4
)

// LeaseRecordLen is the SCALE length of pallet-lease's Lease record at the
// runtime block-number width (u32): provider, consumer, resource_hash,
// start, end, state. Pinned by the committed lease.bin fixture.
const LeaseRecordLen = 32 + 32 + 32 + 4 + 4 + 1

// Lease is one decoded Leases[lease_id] value.
type Lease struct {
	Provider     Account
	Consumer     Account
	ResourceHash [32]byte
	Start        uint32
	End          uint32
	State        LeaseState
}

// DecodeLease reads one Leases[lease_id] value. It refuses any other length
// and any state index it does not know.
func DecodeLease(b []byte) (Lease, error) {
	if len(b) != LeaseRecordLen {
		return Lease{}, fmt.Errorf("tenantcall: lease record is %d bytes, expected %d", len(b), LeaseRecordLen)
	}
	var l Lease
	copy(l.Provider[:], b[0:32])
	copy(l.Consumer[:], b[32:64])
	copy(l.ResourceHash[:], b[64:96])
	l.Start = binary.LittleEndian.Uint32(b[96:100])
	l.End = binary.LittleEndian.Uint32(b[100:104])
	l.State = LeaseState(b[104])
	if l.State > LeaseDisputed {
		return Lease{}, fmt.Errorf("tenantcall: unknown lease state %d refused", b[104])
	}
	return l, nil
}

// LeaseEndedHolds is the LEASE_ENDED rule (C1): the record's end is at or
// before the anchor block's number, and the lease is not Created. A lease
// that never started has no end to compare, and a Created lease whose end an
// abandon or a tenant cancel pulled to now does not pass.
func LeaseEndedHolds(l Lease, anchorBlock uint32) bool {
	return l.State != LeaseCreated && l.End <= anchorBlock
}
