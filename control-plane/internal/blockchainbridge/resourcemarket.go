package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	resourceMarketPalletIndex = 11
	announceOfferForCallIndex = 2
	removeOfferForCallIndex   = 3
)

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
// Zone and VirtualizationCapable are NOT carried by announce_offer_for:
// they are declared via declare_offer_attributes_for (a separate call
// this bridge does not make yet) and the pallet PRESERVES them across an
// offer replacement, so an announce never clears or sets them.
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
}

// ErrOfferAnnouncementUnconfirmed reports that announce_offer_for was
// accepted into the transaction pool, but the announced offer never
// appeared in pallet-resource-market's finalized Offers map within
// offerAnnouncementConfirmTimeout (issue #318): pool acceptance is not
// inclusion. The failure mode this exists for is a dispatch that reverts
// on-chain -- the pallet's InvalidResources (cpu/ram/storage must all be
// > 0) or ProviderNotActive guards -- which the pre-#318 bridge never
// noticed and re-announced every tick forever with no visible error. The
// wrapped detail names what the finalized read actually showed (no entry
// vs a different offer). A read failure DURING the confirmation surfaces
// as itself, never as this error: unknown is not absent. Callers should
// surface it as a distinct, retryable failure -- the resourcemarket
// reconciler logs it and retries on its next tick, which is safe because
// announce_offer_for replaces idempotently.
var ErrOfferAnnouncementUnconfirmed = errors.New("blockchainbridge: announce_offer_for submitted but the offer never landed in finalized state")

// offerAnnouncementConfirmTimeout bounds how long AnnounceOfferFor waits
// for the announced offer to land in the finalized Offers map. Without a
// bound the confirmation would wait for a finality that can never arrive
// when the dispatch reverted (#318's exact failure); 15s covers several
// dev-chain finality windows and bounds how long one provider can stall a
// reconcile pass (the reconciler's own tick is 30s). On expiry the caller
// gets ErrOfferAnnouncementUnconfirmed and its retry loop takes over. A
// var, not a const, so this package's tests can shorten it; production
// never changes it.
var offerAnnouncementConfirmTimeout = 15 * time.Second

// AnnounceOfferFor publishes or replaces provider's resource offer via
// pallet-resource-market's announce_offer_for, gated by AnnounceOrigin
// (EnsureRoot -- this bridge's sudo account) since the Provider Agent
// never talks to the chain directly (AGENTS.md). Idempotent: replacing an
// existing offer is a normal call, not an error, matching the pallet.
//
// It returns only after the announced offer is CONFIRMED in finalized
// storage (issue #318): the submit is followed by a bounded read-back of
// Offers[provider] at the finalized head -- the same
// state_getStorage-at-finalized-head pattern finalizedProvider uses --
// because transaction-pool acceptance is not inclusion. An offer that
// never lands, or lands different from what was announced, surfaces as
// ErrOfferAnnouncementUnconfirmed; a read failure surfaces as itself
// (unknown is never confused with absent). The caller bounds the whole
// operation through ctx on top of this (the reconciler's shutdown must
// cut the wait short, not wait out the full bound).
//
// The call carries cpu/ram/storage/capabilities only; zone and
// virtualization_capable are declared via declare_offer_attributes_for
// and preserved across a replacement by the pallet, so the confirmation
// compares the four announced fields and nothing else.
func (r *Registrar) AnnounceOfferFor(ctx context.Context, provider [32]byte, offer ResourceOffer) error {
	// The context-aware lock, not r.mu.Lock(): the confirmation wait can
	// now hold the mutex for seconds, and a cancelled caller must be able
	// to leave instead of parking on Lock() forever (registrar.go's lock
	// doc records the real failure mode that motivated it).
	if err := r.lock(ctx); err != nil {
		return err
	}
	defer r.mu.Unlock()

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return err
	}
	nonce, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return err
	}

	inner := []byte{resourceMarketPalletIndex, announceOfferForCallIndex}
	inner = append(inner, provider[:]...)
	cpu := make([]byte, 4)
	binary.LittleEndian.PutUint32(cpu, offer.CPUMillicores)
	inner = append(inner, cpu...)
	ram := make([]byte, 8)
	binary.LittleEndian.PutUint64(ram, offer.RAMMB)
	inner = append(inner, ram...)
	storage := make([]byte, 8)
	binary.LittleEndian.PutUint64(storage, offer.StorageGB)
	inner = append(inner, storage...)
	inner = append(inner, encodeBoundedBytes(offer.Capabilities)...)

	if _, err = r.submitSigned(ctx, append([]byte{sudoPalletIndex, sudoCallIndex}, inner...), nonce, version, genesis); err != nil {
		return err
	}
	return r.confirmOfferAnnounced(ctx, provider, offer)
}

// confirmOfferAnnounced polls the finalized Offers map until it carries
// the announced offer or the bound ends (issue #318). The verdict
// discipline mirrors roundseed's read path: a matching finalized read is
// the only success; a failed read surfaces as itself (unknown is not
// absent); the caller's ctx cancellation surfaces as itself (a shutdown
// is not "the chain never landed it"); only a bound expiry with successful
// reads in hand is ErrOfferAnnouncementUnconfirmed, reporting what the
// last finalized read actually showed.
func (r *Registrar) confirmOfferAnnounced(ctx context.Context, provider [32]byte, want ResourceOffer) error {
	confirmCtx, cancel := context.WithTimeout(ctx, offerAnnouncementConfirmTimeout)
	defer cancel()

	var (
		haveRead  bool
		lastHead  string
		lastOffer ResourceOffer
		lastFound bool
	)
	for {
		head, err := r.rpc.FinalizedHead(confirmCtx)
		if err == nil {
			offer, found, readErr := r.rpc.FinalizedOffer(confirmCtx, provider, head)
			if readErr == nil {
				haveRead, lastHead, lastOffer, lastFound = true, head, offer, found
				if found && offerMatchesAnnounced(offer, want) {
					return nil
				}
			} else if confirmCtx.Err() == nil && ctx.Err() == nil {
				return fmt.Errorf("read back the announced offer at finalized head %s: %w", head, readErr)
			}
		} else if confirmCtx.Err() == nil && ctx.Err() == nil {
			return fmt.Errorf("read back the announced offer: resolve the finalized head: %w", err)
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("read back the announced offer for provider %x: %w", provider, ctx.Err())
		case <-confirmCtx.Done():
			if ctx.Err() != nil {
				return fmt.Errorf("read back the announced offer for provider %x: %w", provider, ctx.Err())
			}
			if !haveRead {
				return fmt.Errorf("%w: the finalized read never completed within %s", ErrOfferAnnouncementUnconfirmed, offerAnnouncementConfirmTimeout)
			}
			return fmt.Errorf("%w: %s at finalized head %s after %s (want cpu=%d ram_mb=%d storage_gb=%d capabilities=%q) -- the dispatch reverted on-chain (pallet-resource-market's InvalidResources / ProviderNotActive guards), the extrinsic was dropped, or finality was slower than the bound",
				ErrOfferAnnouncementUnconfirmed,
				describeOfferRead(lastFound, lastOffer), lastHead, offerAnnouncementConfirmTimeout,
				want.CPUMillicores, want.RAMMB, want.StorageGB, want.Capabilities)
		case <-time.After(r.pollInterval):
		}
	}
}

// offerMatchesAnnounced reports whether a finalized read carries the
// announced capacity fields. It compares ONLY the four fields
// announce_offer_for carries (cpu, ram, storage, capabilities): the
// pallet preserves zone + virtualization_capable across a replacement
// (they arrive via declare_offer_attributes_for, a call this bridge does
// not make), so comparing them here would report a permanent mismatch
// for every provider whose declared attributes predate the announce.
func offerMatchesAnnounced(got, want ResourceOffer) bool {
	return got.CPUMillicores == want.CPUMillicores &&
		got.RAMMB == want.RAMMB &&
		got.StorageGB == want.StorageGB &&
		bytes.Equal(got.Capabilities, want.Capabilities)
}

// describeOfferRead renders what a successful finalized read actually
// showed, for the named error's detail: absence and a different offer are
// different operator-facing failures (a reverted announce vs a state the
// announce did not replace).
func describeOfferRead(found bool, offer ResourceOffer) string {
	if !found {
		return "no Offers entry at the finalized head"
	}
	return fmt.Sprintf("a different offer (cpu=%d ram_mb=%d storage_gb=%d capabilities=%d bytes zone=%q virtualization_capable=%t)",
		offer.CPUMillicores, offer.RAMMB, offer.StorageGB, len(offer.Capabilities), offer.Zone, offer.VirtualizationCapable)
}

// RemoveOfferFor withdraws provider's offer via remove_offer_for. Same
// origin/submission shape as AnnounceOfferFor.
func (r *Registrar) RemoveOfferFor(ctx context.Context, provider [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return err
	}
	nonce, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return err
	}

	inner := []byte{resourceMarketPalletIndex, removeOfferForCallIndex}
	inner = append(inner, provider[:]...)

	_, err = r.submitSigned(ctx, append([]byte{sudoPalletIndex, sudoCallIndex}, inner...), nonce, version, genesis)
	return err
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

// decodeResourceOffer decodes the SIX-field on-chain ResourceOffer in the
// field order pallet_resource_market::pallet::ResourceOffer declares:
//
//	cpu:                    u32 little-endian
//	ram:                    u64 little-endian
//	storage:                u64 little-endian
//	capabilities:           BoundedVec<u8, _> -- compact length prefix + raw bytes
//	zone:                   BoundedVec<u8, _> -- compact length prefix + raw bytes
//	virtualization_capable: bool -- exactly one byte, strictly 0x00 or 0x01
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
	if len(tail) != 1 {
		return ResourceOffer{}, fmt.Errorf("resource offer has %d byte(s) after its zone field; the six-field layout ends with exactly one virtualization_capable bool", len(tail))
	}
	switch tail[0] {
	case 0:
		offer.VirtualizationCapable = false
	case 1:
		offer.VirtualizationCapable = true
	default:
		return ResourceOffer{}, fmt.Errorf("resource offer virtualization_capable is 0x%02x, not a SCALE bool (0x00 or 0x01)", tail[0])
	}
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
