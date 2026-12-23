package blockchainbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
)

// pallet-resource-market has no Control-Plane-signed call since ADR-049 §2
// (issue #337): the root-gated announce_offer_for, remove_offer_for and
// declare_offer_attributes_for (call_index 2, 3, 5) are retired and a
// provider publishes its own offer. This file only READS finalized offers.

// ResourceOffer mirrors pallet-resource-market's on-chain ResourceOffer
// (blockchain/pallets/resource-market/src/lib.rs) field for field, in
// declaration order. Units are this bridge's own documented convention --
// the pallet's u32/u64 fields carry no unit by themselves, and issue #15
// explicitly asks for units to be defined, not left implicit:
//
//   - CPUMillicores: millicores (1000 = one whole core), matching the same
//     conversion workloadapi.CPUCoresToMillicores and the scheduler use
//     for every other CPU comparison in this codebase.
//   - RAMMB: megabytes, matching ResourceCapability.ram_*_mb on the wire.
//   - StorageGB: gigabytes, matching ResourceCapability.storage_*_gb.
//
// Since ADR-038 §4 / ADR-033 §7 the on-chain struct carries six fields:
// ADR-026's availability zone (empty = undeclared) and the fail-closed VM
// capability moved on-chain so a scheduling decision can depend on them
// from finalized state alone. Issue #315: this bridge's decoder still
// read the pre-ADR-038 four-field shape and refused every current offer
// with "trailing bytes past its capabilities field". The six-field layout
// is pinned two-sided by the runtime golden fixture testdata/offer.bin
// (regenerated from the REAL pallet_resource_market::ResourceOffer by
// blockchain/runtime/src/golden_fixtures.rs) and the Go test that decodes
// those exact bytes -- a format change on either side fails a test instead
// of silently misreading a live offer.
//
// Zone and VirtualizationCapable are NOT carried by announce_offer: they are
// declared via declare_offer_attributes and the pallet PRESERVES them across
// an offer replacement, so an announce never clears or sets them.
type ResourceOffer struct {
	CPUMillicores uint32
	RAMMB         uint64
	StorageGB     uint64
	Capabilities  []byte
	// Zone is ADR-026's availability-zone name (on-chain since ADR-038
	// §4). Empty string = undeclared, the same "" convention
	// Candidate.Zone uses; it must never read as a neutral default that
	// could satisfy a zone constraint.
	Zone string
	// VirtualizationCapable is ADR-033 §7's fail-closed VM capability:
	// false-by-default, "unset" and "explicitly false" deliberately
	// indistinguishable, so an offer that never declared VM capability
	// can never satisfy a requires-VM workload.
	VirtualizationCapable bool
	// GPUCount and GPUClass are ADR-054 §3.4's declared GPU capacity, set
	// by declare_offer_gpu (preserved across an announce). Zero and empty
	// mean no GPU. Nothing in the Control Plane reads them for placement.
	GPUCount uint8
	GPUClass string
}

// FinalizedOffer reads pallet-resource-market's Offers map at blockHash
// for provider. found is false when no offer is published -- a normal
// state (never announced, or withdrawn), not a read failure.
func (c *RPCClient) FinalizedOffer(ctx context.Context, provider [32]byte, blockHash string) (ResourceOffer, bool, error) {
	value, found, err := c.Storage(ctx, resourceMarketOfferStorageKey(provider), blockHash)
	if err != nil {
		return ResourceOffer{}, false, err
	}
	if !found {
		return ResourceOffer{}, false, nil
	}
	offer, err := decodeResourceOffer(value)
	if err != nil {
		return ResourceOffer{}, false, err
	}
	return offer, true, nil
}

func resourceMarketOfferStorageKey(provider [32]byte) string {
	return mapStorageKey("ResourceMarket", "Offers", provider)
}

// decodeResourceOffer decodes the EIGHT-field on-chain ResourceOffer in the
// field order pallet_resource_market::pallet::ResourceOffer declares:
//
//	cpu:                    u32 little-endian
//	ram:                    u64 little-endian
//	storage:                u64 little-endian
//	capabilities:           BoundedVec<u8, _> -- compact length prefix + raw bytes
//	zone:                   BoundedVec<u8, _> -- compact length prefix + raw bytes
//	virtualization_capable: bool -- exactly one byte, strictly 0x00 or 0x01
//	gpu_count:              u8
//	gpu_class:              BoundedVec<u8, _> -- compact length prefix + raw bytes
//
// Issue #315: this decoder used to read the pre-ADR-038 four-field shape
// (cpu/ram/storage/capabilities) and refused every current six-field
// offer with "trailing bytes past its capabilities field" -- the zone +
// virtualization bytes ADR-038 §4 / ADR-033 §7 added. The layout is
// pinned two-sided: the runtime regenerates testdata/offer.bin from the
// REAL struct (blockchain/runtime/src/golden_fixtures.rs) and
// TestDecodeResourceOfferMatchesTheRuntimeGoldenFixture decodes those
// exact bytes field for field here, so a format change on either side
// fails a test instead of silently misreading a live offer.
func decodeResourceOffer(data []byte) (ResourceOffer, error) {
	if len(data) < 20 {
		return ResourceOffer{}, errors.New("resource offer is shorter than its fixed-size fields")
	}
	offer := ResourceOffer{
		CPUMillicores: binary.LittleEndian.Uint32(data[0:4]),
		RAMMB:         binary.LittleEndian.Uint64(data[4:12]),
		StorageGB:     binary.LittleEndian.Uint64(data[12:20]),
	}
	capabilities, capsEnd, err := decodeBoundedBytesField(data[20:], "capabilities")
	if err != nil {
		return ResourceOffer{}, err
	}
	offer.Capabilities = capabilities
	zone, zoneEnd, err := decodeBoundedBytesField(data[20+capsEnd:], "zone")
	if err != nil {
		return ResourceOffer{}, err
	}
	offer.Zone = string(zone)
	tail := data[20+capsEnd+zoneEnd:]
	if len(tail) < 2 {
		return ResourceOffer{}, fmt.Errorf("resource offer has %d byte(s) after its zone field; the eight-field layout needs virtualization_capable, gpu_count and gpu_class", len(tail))
	}
	switch tail[0] {
	case 0:
		offer.VirtualizationCapable = false
	case 1:
		offer.VirtualizationCapable = true
	default:
		return ResourceOffer{}, fmt.Errorf("resource offer virtualization_capable is 0x%02x, not a SCALE bool (0x00 or 0x01)", tail[0])
	}
	offer.GPUCount = tail[1]
	class, classEnd, err := decodeBoundedBytesField(tail[2:], "gpu_class")
	if err != nil {
		return ResourceOffer{}, err
	}
	if rest := len(tail) - 2 - classEnd; rest != 0 {
		return ResourceOffer{}, fmt.Errorf("resource offer has %d trailing byte(s) after gpu_class", rest)
	}
	offer.GPUClass = string(class)
	return offer, nil
}

// decodeBoundedBytesField decodes one BoundedVec<u8, _>-shaped field: a
// compact length prefix followed by exactly that many raw bytes. It
// returns a copy of the bytes (never aliasing the input) and the offset
// just past the field. A length that overflows the remaining data -- or
// overflows int on the way -- is an error, never a panic or a short read.
func decodeBoundedBytesField(data []byte, field string) ([]byte, int, error) {
	length, offset, err := decodeCompactUint(data)
	if err != nil {
		return nil, 0, fmt.Errorf("resource offer %s length prefix: %w", field, err)
	}
	if length > uint64(len(data)-offset) {
		return nil, 0, fmt.Errorf("resource offer %s length %d exceeds the encoded value", field, length)
	}
	end := offset + int(length)
	if end < offset { // int overflow on 32-bit platforms: fail closed
		return nil, 0, fmt.Errorf("resource offer %s length %d exceeds the encoded value", field, length)
	}
	return append([]byte(nil), data[offset:end]...), end, nil
}

// encodeBoundedBytes SCALE-encodes a BoundedVec<u8, _>/Vec<u8>: a compact
// length prefix followed by the raw bytes -- the same shape
// decodeResourceOffer's capabilities and zone fields decode, and the
// shape announce_offer_for's capabilities argument takes on the wire.
func encodeBoundedBytes(value []byte) []byte {
	encoded := compactUint(uint64(len(value)))
	return append(encoded, value...)
}
