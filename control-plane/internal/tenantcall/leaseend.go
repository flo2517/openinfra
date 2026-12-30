package tenantcall

import (
	"encoding/binary"
	"fmt"
)

// EndReason is pallet-lease's EndReason, by its SCALE index: which call ended
// a lease (ADR-045 Amendment 10). A lease that ended before runtime version 45
// has none.
type EndReason uint8

const (
	EndTenantStopped EndReason = iota
	EndProviderClosed
	EndTermOver
	EndGovernanceRuling
	EndCancelledBeforeStart
	EndAbandonedBeforeStart
)

var endReasonNames = [...]string{
	EndTenantStopped:        "tenant-stopped",
	EndProviderClosed:       "provider-closed",
	EndTermOver:             "term-over",
	EndGovernanceRuling:     "governance-ruling",
	EndCancelledBeforeStart: "cancelled-before-start",
	EndAbandonedBeforeStart: "abandoned-before-start",
}

func (r EndReason) String() string { return endReasonNames[r] }

// LeaseEnd is one decoded LeaseEnds[lease_id] value.
type LeaseEnd struct {
	Reason EndReason
	At     uint32
}

// DecodeLeaseEnd refuses any other length and any reason it does not know.
func DecodeLeaseEnd(b []byte) (LeaseEnd, error) {
	if len(b) != 5 {
		return LeaseEnd{}, fmt.Errorf("tenantcall: lease end is %d bytes, expected 5", len(b))
	}
	if int(b[0]) >= len(endReasonNames) {
		return LeaseEnd{}, fmt.Errorf("tenantcall: unknown end reason %d refused", b[0])
	}
	return LeaseEnd{Reason: EndReason(b[0]), At: binary.LittleEndian.Uint32(b[1:])}, nil
}
