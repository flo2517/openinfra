package blockchainbridge

// Readers of pallet-escrow's finalized records, for the tenant tooling and the
// kill-test client. The Control Plane submits no settlement: a provider is paid
// by the signed statements its own Agent submits, in chain_mode "verify" or
// "pull" (docs/adr/029-metering-billing-escrow-settlement.md, Amendment 1).

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"golang.org/x/crypto/blake2b"
)

const (
	// auraSlotSeconds is the chain's Aura slot time in seconds. Derivation,
	// verified at implementation time (issue #51 slice 1): the runtime sets
	// pallet-aura's SlotDuration to pallet_aura::MinimumPeriodTimesTwo over
	// pallet_timestamp's MinimumPeriod = ConstU64<1_500> milliseconds
	// (blockchain/runtime/src/lib.rs), i.e. 3000 ms, and the running dev
	// chain produces four blocks per twelve seconds. The runtime names it
	// BLOCK_TIME_MS and derives its window constants from it. (The design
	// document's §3.3 guessed 6 s.) TestAuraSlotDurationMatchesRuntime
	// fails if BLOCK_TIME_MS or the SlotDuration wiring changes, so this
	// constant can never drift silently.
	auraSlotSeconds int64 = 3
	// BlockSeconds is the same figure for the tenant tooling, which turns the
	// blocks left of a lease into time (ADR-068 Amendment 1).
	BlockSeconds = auraSlotSeconds

	// pallet-escrow EscrowState discriminants (declaration order in
	// blockchain/pallets/escrow/src/lib.rs).
	escrowStateFunded    byte = 0
	escrowStateCompleted byte = 1
	escrowStateRefunded  byte = 2
	escrowStateDisputed  byte = 3
	escrowStateDegraded  byte = 4
)

// onchainEscrow is the decoded pallet-escrow EscrowRecord
// (the full record is decoded strictly -- every byte consumed or the
// decode fails -- so a runtime layout change is a loud error, not a
// silent misread).
type onchainEscrow struct {
	Payer                 [32]byte
	Provider              [32]byte
	LeaseID               uint64
	MaxCharge             uint64
	Price                 OnchainPriceSchedule
	MeteringSchemaVersion uint16
	LastEvidenceSequence  uint64
	State                 byte
	FundedAt              uint32
	SettledAt             *uint32
	DisputedOnce          bool
	CumulativeCharged     uint64
	LastPeriodEnd         uint64
	// LastPeriodEndBlock is ADR-047 Amendment 2 §2's block-number
	// counterpart of LastPeriodEnd (issue #231 slice 3): the block at
	// which the escrow accepted its most recent charged period, written
	// by complete_and_payout and stream_settle. Present from storage
	// version 2 (spec 18) onward; the migration backfilled it from
	// settled_at for settled-never-disputed escrows. Nothing here uses
	// it (settle_provider_reward reads it on-chain); it is decoded so the strict layout check stays exact.
	LastPeriodEndBlock *uint32
	LastStreamedAt     *uint32
}

func (e onchainEscrow) stateName() string {
	switch e.State {
	case escrowStateFunded:
		return "Funded"
	case escrowStateCompleted:
		return "Completed"
	case escrowStateRefunded:
		return "Refunded"
	case escrowStateDisputed:
		return "Disputed"
	case escrowStateDegraded:
		return "Degraded"
	default:
		return fmt.Sprintf("unknown(%d)", e.State)
	}
}

// decodeEscrowRecord decodes the SCALE encoding of EscrowRecord exactly
// as pallet-escrow declares it: two AccountIds, lease_id u64, max_charge
// u64, PriceSchedule (four u64s), metering_schema_version u16,
// last_evidence_sequence u64, state (one-byte enum), funded_at u32,
// settled_at Option<u32>, disputed_once bool, cumulative_charged u64,
// last_period_end u64 (Unix seconds since #234 -- the evidence period's
// own unit), last_period_end_block Option<u32> (ADR-047 Amendment 2 §2's
// block-number counterpart, issue #231 slice 3 -- the block of the last
// charged period's acceptance), last_streamed_at Option<u32>. Every read
// is bounds-checked and the buffer must be consumed exactly.
//
// Transition-window note (issue #249): this decoder reads
// last_period_end at the post-#248 width (u64). Against a pre-#248
// (spec <= 5) record it either fails closed -- a last_streamed_at=None
// record leaves the widened 8-byte read three bytes short (five are
// available: the u32 plus the 0x00 tag; four short across the whole
// record) ("truncated") -- or, for
// last_streamed_at=Some records, silently misreads: the Option tag and
// the first value bytes land inside the 8-byte read, yielding a garbage
// LastPeriodEnd and LastStreamedAt=None with no error -- the same
// silent corruption the runtime's MigrateEscrowStorageVersion gate
// (issue #249) exists to make impossible. No CP-side change is needed
// or possible: the CP only READS EscrowRecord (it never writes it), the
// gate refuses any runtime upgrade over pre-#248 escrow state, and this
// bridge's exact-match spec-version gate refuses every node old enough
// to hold such a record -- so no spec-7 chain can carry one and no
// bridge can talk to a chain that does.
func decodeEscrowRecord(value []byte) (onchainEscrow, error) {
	var escrow onchainEscrow
	offset := 0
	readBytes := func(n int) ([]byte, error) {
		if len(value)-offset < n {
			return nil, fmt.Errorf("escrow record truncated: need %d bytes at offset %d of %d", n, offset, len(value))
		}
		chunk := value[offset : offset+n]
		offset += n
		return chunk, nil
	}
	readUint := func(dst *uint64, size int, name string) error {
		chunk, err := readBytes(size)
		if err != nil {
			return err
		}
		switch size {
		case 2:
			*dst = uint64(binary.LittleEndian.Uint16(chunk))
		case 4:
			*dst = uint64(binary.LittleEndian.Uint32(chunk))
		case 8:
			*dst = binary.LittleEndian.Uint64(chunk)
		default:
			return fmt.Errorf("escrow record: unsupported read width %d for %s", size, name)
		}
		return nil
	}
	readOptionUint32 := func(dst **uint32, name string) error {
		prefix, err := readBytes(1)
		if err != nil {
			return err
		}
		switch prefix[0] {
		case 0:
			return nil
		case 1:
			chunk, err := readBytes(4)
			if err != nil {
				return err
			}
			number := binary.LittleEndian.Uint32(chunk)
			*dst = &number
			return nil
		default:
			return fmt.Errorf("escrow record: %s has an invalid Option prefix %d", name, prefix[0])
		}
	}

	payer, err := readBytes(32)
	if err != nil {
		return onchainEscrow{}, err
	}
	copy(escrow.Payer[:], payer)
	provider, err := readBytes(32)
	if err != nil {
		return onchainEscrow{}, err
	}
	copy(escrow.Provider[:], provider)
	if err := readUint(&escrow.LeaseID, 8, "lease_id"); err != nil {
		return onchainEscrow{}, err
	}
	if err := readUint(&escrow.MaxCharge, 8, "max_charge"); err != nil {
		return onchainEscrow{}, err
	}
	if err := readUint(&escrow.Price.CPUCoreSecond, 8, "price.cpu_core_second"); err != nil {
		return onchainEscrow{}, err
	}
	if err := readUint(&escrow.Price.RAMMBSecond, 8, "price.ram_mb_second"); err != nil {
		return onchainEscrow{}, err
	}
	if err := readUint(&escrow.Price.StorageGBSecond, 8, "price.storage_gb_second"); err != nil {
		return onchainEscrow{}, err
	}
	if err := readUint(&escrow.Price.NetworkMB, 8, "price.network_mb"); err != nil {
		return onchainEscrow{}, err
	}
	var schema uint64
	if err := readUint(&schema, 2, "metering_schema_version"); err != nil {
		return onchainEscrow{}, err
	}
	if schema > math.MaxUint16 {
		return onchainEscrow{}, errors.New("escrow record: metering_schema_version exceeds u16")
	}
	escrow.MeteringSchemaVersion = uint16(schema)
	if err := readUint(&escrow.LastEvidenceSequence, 8, "last_evidence_sequence"); err != nil {
		return onchainEscrow{}, err
	}
	state, err := readBytes(1)
	if err != nil {
		return onchainEscrow{}, err
	}
	escrow.State = state[0]
	var fundedAt uint64
	if err := readUint(&fundedAt, 4, "funded_at"); err != nil {
		return onchainEscrow{}, err
	}
	if fundedAt > math.MaxUint32 {
		return onchainEscrow{}, errors.New("escrow record: funded_at exceeds u32")
	}
	escrow.FundedAt = uint32(fundedAt)
	if err := readOptionUint32(&escrow.SettledAt, "settled_at"); err != nil {
		return onchainEscrow{}, err
	}
	disputed, err := readBytes(1)
	if err != nil {
		return onchainEscrow{}, err
	}
	if disputed[0] > 1 {
		return onchainEscrow{}, fmt.Errorf("escrow record: disputed_once is not a bool (%d)", disputed[0])
	}
	escrow.DisputedOnce = disputed[0] == 1
	if err := readUint(&escrow.CumulativeCharged, 8, "cumulative_charged"); err != nil {
		return onchainEscrow{}, err
	}
	if err := readUint(&escrow.LastPeriodEnd, 8, "last_period_end"); err != nil {
		return onchainEscrow{}, err
	}
	// ADR-047 Amendment 2 §2 (issue #231 slice 3): the block-number
	// counterpart of last_period_end, declared immediately after it in
	// the Rust struct -- read in the same position. Option<u32> like
	// settled_at/last_streamed_at.
	if err := readOptionUint32(&escrow.LastPeriodEndBlock, "last_period_end_block"); err != nil {
		return onchainEscrow{}, err
	}
	if err := readOptionUint32(&escrow.LastStreamedAt, "last_streamed_at"); err != nil {
		return onchainEscrow{}, err
	}
	if offset != len(value) {
		return onchainEscrow{}, fmt.Errorf("escrow record has %d unconsumed bytes: runtime layout changed", len(value)-offset)
	}
	return escrow, nil
}

// escrowStorageKey addresses pallet-escrow's Escrows StorageMap
// (Blake2_128Concat over the u64 lease_id) -- the same construction
// leaseStorageKey uses for pallet-lease's Leases map.
func escrowStorageKey(leaseID uint64) string {
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, leaseID)
	key := append(twox128([]byte("Escrow")), twox128([]byte("Escrows"))...)
	digest, _ := blake2b.New(16, nil)
	_, _ = digest.Write(encoded)
	key = append(key, digest.Sum(nil)...)
	key = append(key, encoded...)
	return "0x" + hex.EncodeToString(key)
}

// escrowTermsStorageKey is pallet-escrow's EscrowTerms[lease_id] key, built
// like escrowStorageKey.
func escrowTermsStorageKey(leaseID uint64) string {
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, leaseID)
	key := append(twox128([]byte("Escrow")), twox128([]byte("EscrowTerms"))...)
	digest, _ := blake2b.New(16, nil)
	_, _ = digest.Write(encoded)
	key = append(key, digest.Sum(nil)...)
	key = append(key, encoded...)
	return "0x" + hex.EncodeToString(key)
}

// FinalizedEscrowLimits reads the usage limits of a lease's escrow at the
// finalized head. found=false means there is none: no escrow, or one funded
// before ADR-029 Amendment 1.
func FinalizedEscrowLimits(ctx context.Context, rpc *RPCClient, leaseID uint64) (OnchainUsageLimits, bool, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return OnchainUsageLimits{}, false, err
	}
	value, found, err := rpc.Storage(ctx, escrowTermsStorageKey(leaseID), head)
	if err != nil || !found {
		return OnchainUsageLimits{}, found, err
	}
	limits, err := decodeEscrowLimits(value)
	if err != nil {
		return OnchainUsageLimits{}, false, fmt.Errorf("decode escrow terms for lease %d: %w", leaseID, err)
	}
	return limits, true, nil
}

// decodeEscrowLimits reads BillingTerms: UsageLimits (u32, u64, u64, u64)
// then funded_at_secs (u64).
func decodeEscrowLimits(value []byte) (OnchainUsageLimits, error) {
	const encodedLength = 4 + 4*8
	if len(value) != encodedLength {
		return OnchainUsageLimits{}, fmt.Errorf("billing terms are %d bytes, want %d", len(value), encodedLength)
	}
	return OnchainUsageLimits{
		CPUMillicores:      binary.LittleEndian.Uint32(value[0:4]),
		RAMMB:              binary.LittleEndian.Uint64(value[4:12]),
		StorageGB:          binary.LittleEndian.Uint64(value[12:20]),
		NetworkMBPerSecond: binary.LittleEndian.Uint64(value[20:28]),
	}, nil
}

// finalizedEscrow point-reads one lease's escrow record at the current
// finalized head. found=false means no escrow exists for the lease (it
// was never funded, or never existed), which is not an error.
func (r *Registrar) finalizedEscrow(ctx context.Context, leaseID uint64) (onchainEscrow, bool, error) {
	return FinalizedEscrowAt(ctx, r.rpc, leaseID)
}

// FinalizedEscrowAt reads pallet-escrow's Escrows[lease_id] at the finalized
// head, for callers that hold only the RPC client (tenant tooling, which has no
// Registrar). found=false means the lease has no escrow.
func FinalizedEscrowAt(ctx context.Context, rpc *RPCClient, leaseID uint64) (onchainEscrow, bool, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return onchainEscrow{}, false, err
	}
	value, found, err := rpc.Storage(ctx, escrowStorageKey(leaseID), head)
	if err != nil || !found {
		return onchainEscrow{}, found, err
	}
	escrow, err := decodeEscrowRecord(value)
	if err != nil {
		return onchainEscrow{}, false, fmt.Errorf("decode escrow record for lease %d: %w", leaseID, err)
	}
	if escrow.LeaseID != leaseID {
		return onchainEscrow{}, false, fmt.Errorf("escrow storage for lease %d decoded lease_id %d", leaseID, escrow.LeaseID)
	}
	return escrow, true, nil
}

// FinalizedEscrowStateAt is FinalizedEscrowAt reduced to the state name
// ("Funded", "Completed", ...); found=false means the lease has no escrow.
func FinalizedEscrowStateAt(ctx context.Context, rpc *RPCClient, leaseID uint64) (string, bool, error) {
	escrow, found, err := FinalizedEscrowAt(ctx, rpc, leaseID)
	if err != nil || !found {
		return "", found, err
	}
	return escrow.stateName(), true, nil
}

// EscrowView is the part of a finalized escrow record a tenant needs to check
// what was funded: who paid, for which provider, the cap, the prices and the
// metering schema, plus the state name.
type EscrowView struct {
	Payer     [32]byte
	Provider  [32]byte
	MaxCharge uint64
	Price     OnchainPriceSchedule
	Schema    uint16
	State     string
	// Charged is what the accepted statements have charged so far.
	Charged uint64
}

// FinalizedEscrowView reads Escrows[lease_id] at the finalized head as an
// EscrowView. found=false means the lease has no escrow.
func FinalizedEscrowView(ctx context.Context, rpc *RPCClient, leaseID uint64) (EscrowView, bool, error) {
	escrow, found, err := FinalizedEscrowAt(ctx, rpc, leaseID)
	if err != nil || !found {
		return EscrowView{}, found, err
	}
	return EscrowView{
		Payer:     escrow.Payer,
		Provider:  escrow.Provider,
		MaxCharge: escrow.MaxCharge,
		Price:     escrow.Price,
		Schema:    escrow.MeteringSchemaVersion,
		State:     escrow.stateName(),
		Charged:   escrow.CumulativeCharged,
	}, true, nil
}
