package blockchainbridge

// Issue #51 slice 1 (design docs/51-streaming-payments-design.md §3):
// the settlement relay -- the Control Plane's outbox-driven worker that
// turns accepted metering evidence into finalized on-chain settlements.
//
// Lifecycle of one outbox row (design §3.2's status machine):
//
//	queued -> submitting  (claim: FOR UPDATE SKIP LOCKED, attempts+1)
//	submitting -> finalized      (our evidence accepted on-chain, inclusion finalized)
//	submitting -> superseded     (the chain already holds this evidence or a higher
//	                             sequence for the lease: a success for the accrual,
//	                             not a failure -- design §3.2/J8)
//	submitting -> queued         (detected reorg of the recorded inclusion, transient
//	                             failure, or relay deadline: attempts retained, resubmitted
//	                             after the backoff floor -- exactly-once is guaranteed by
//	                             the chain-side sequence dedupe, design §3.4 layer 3)
//	submitting -> failed_terminal(bounded attempts exhausted, or a conversion that can
//	                             never succeed: operator-visible, never silently dropped)
//
// A row in 'queued' with attempts > 0 additionally respects a backoff
// floor on updated_at before it can be claimed again -- that floor is
// what holds a disputed-escrow row "queued with a backoff" (design §3.6)
// instead of spamming doomed submissions, and what spaces out retries
// after a transient failure.
//
// Finality gating follows the registrar's established pattern, extended
// with the one thing settlements need that lease/provider finalization
// does not: the relay records the inclusion block (number + hash) it
// found its own extrinsic in, and only calls a settlement finalized once
// that block is GRANDPA-finalized -- a recorded block hash that stops
// being canonical at its height means the inclusion was reverted, and the
// row goes back to queued (design §3.9).
//
// Confirmation is storage-based, not event-based: after finality the
// relay point-reads pallet-escrow's Escrows map at the finalized head
// (last_evidence_sequence / state) -- the same decode-the-finalized-
// storage approach EnsureLeaseCreated/EnsureLeaseCompleted already use.
// The design's "narrow event reader for EscrowStreamed/EscrowDegraded"
// is satisfied observably (EscrowStreamed <=> last_evidence_sequence
// advanced; EscrowDegraded <=> state == Degraded) without walking
// System.Events, because walking an event vector correctly requires a
// schema for every event type the runtime emits (phase + topics +
// per-event fields); the storage reads are bounded by the relay's own
// lease set and cannot drift the way a partial event schema would.
// Consequence, stated honestly: a submission that the chain rejects as
// EvidenceSequenceReplay *after* inclusion (a third party settled the
// same evidence in between) is classified finalized-with-note rather
// than superseded -- both are terminal successes for the accrual and
// neither can move funds twice (the chain's sequence check is the
// backstop); the deterministic replay case (already accepted at the
// finalized head before we submit) is classified superseded precisely,
// before any transaction is wasted.
//
// Issue #234 (option A) closed the cross-component signature gap this
// file used to carry as a KNOWN GAP: pallet-escrow now verifies the
// Agent's shipped off-chain signing layout (agent-api's METERING_DOMAIN
// canonical bytes, mirrored by control-plane/internal/metering), so the
// signature stored on an evidence row verifies on-chain as-is. The relay
// carries every field that layout covers -- workload_id included -- and
// the summary's period endpoints are the Agent's signed Unix seconds,
// not converted block numbers (the block conversion below survives only
// for the settlement record's onchain_start/onchain_end observability
// columns). Everything else in this file is independent of that decision:
// the outbox, the state machine, and the finality/reorg handling were and
// remain exercised by mock-chain tests.

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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
	//
	// Per design J2 the exact value is not price-critical: the on-chain
	// charge comes from the signed usage counters, never from the converted
	// period, and any consistent linear map keeps contiguous periods
	// contiguous. A wrong slot could at worst cause rejections -- which is
	// why the honest, drift-guarded value is used anyway.
	auraSlotSeconds int64 = 3
	// BlockSeconds is the same figure for the tenant tooling, which turns the
	// blocks left of a lease into time (ADR-068 Amendment 1).
	BlockSeconds = auraSlotSeconds

	// escrowMaxMeteringPeriodBlocks is the bridge's OWN pre-submission
	// sanity bound on the CONVERTED period span (blocks) recorded in
	// onchain_start/onchain_end -- it is NOT a mirror of the runtime's
	// EscrowMaxMeteringPeriod: #263 made that constant an explicit
	// 86_400 SECONDS (Get<u64>, blockchain/runtime/src/lib.rs) compared
	// against the evidence's raw Unix-second period span, while this
	// bound stays in the block domain and is deliberately stricter
	// (14_400 blocks at the 3 s slot ~ 12 h, vs the runtime's ~1 day of
	// seconds).
	// The Agent caps its own summaries at 3600 s, so neither bound is
	// reachable by a well-formed submission; a wrong value here can
	// only reject an over-long period early, never change what the
	// chain accepts. (Issue #249's doc follow-up from PR #263's review:
	// this comment used to claim a mirror relationship that stopped
	// existing with #263 -- the values differ by design.)
	escrowMaxMeteringPeriodBlocks uint32 = 14_400

	// pallet-escrow EscrowState discriminants (declaration order in
	// blockchain/pallets/escrow/src/lib.rs).
	escrowStateFunded    byte = 0
	escrowStateCompleted byte = 1
	escrowStateRefunded  byte = 2
	escrowStateDisputed  byte = 3
	escrowStateDegraded  byte = 4

	// Settlement kinds (escrow_settlements.kind, migration 000025).
	settlementKindStream   = "stream"
	settlementKindTerminal = "terminal"

	// Settlement statuses (escrow_settlements.status).
	settlementStatusQueued         = "queued"
	settlementStatusSubmitting     = "submitting"
	settlementStatusFinalized      = "finalized"
	settlementStatusSuperseded     = "superseded"
	settlementStatusFailedTerminal = "failed_terminal"
)

// Default relay bounds (design §3.10 and J7). All tunable via
// SettlementRelayConfig; the defaults are the design's chiffrées.
const (
	defaultSettlementPollInterval = 2 * time.Second
	defaultSettlementRowDeadline  = 5 * time.Minute
	// staleAfter must exceed rowDeadline so a live worker's heartbeat can
	// never be swept out from under it by another instance.
	defaultSettlementStaleAfter  = 10 * time.Minute
	defaultSettlementBackoff     = 1 * time.Minute
	defaultSettlementMaxAttempts = 5
	// maxSettlementInFlight bounds the relay pool (J7): at most this many
	// settlements are claimed per batch.
	defaultSettlementMaxInFlight = 4
)

// errRowNoLongerClaimed means a guarded transition found the row no
// longer in 'submitting': another Control Plane instance's stale-claim
// sweep (or another worker) moved it while this worker was still
// processing. The worker stops touching the row; the new owner owns it.
var errRowNoLongerClaimed = errors.New("settlement row is no longer claimed by this worker")

// finalizedBlockAnchor is the unix-seconds -> BlockNumber mapping's
// anchor: a finalized header (block number N0, its timestamp T0) per
// design §3.3. Re-read at the start of every relay batch, so conversion
// drift accumulates over at most one batch, not over a lease's lifetime.
type finalizedAnchor struct {
	blockNumber uint64
	timestamp   time.Time
}

// unixSecondsToBlockNumber applies the design §3.3 mapping
//
//	block(ts) = N0 + floor((ts - T0) / slot)
//
// and fails closed on anything that cannot be a valid on-chain block
// number: a negative result (the period predates the anchor's linear
// reach) or a result beyond the runtime's u32 BlockNumber width. The
// floor division is explicit -- Go's integer division truncates toward
// zero, which would round a pre-anchor timestamp the wrong way.
func unixSecondsToBlockNumber(anchor finalizedAnchor, unixSeconds int64) (uint32, error) {
	if unixSeconds < 0 {
		return 0, fmt.Errorf("negative unix timestamp %d", unixSeconds)
	}
	delta := unixSeconds - anchor.timestamp.Unix()
	offset := delta / auraSlotSeconds
	if delta < 0 && offset*auraSlotSeconds != delta {
		offset--
	}
	number := int64(anchor.blockNumber) + offset
	if number < 0 {
		return 0, fmt.Errorf("timestamp %d maps to block %d, before genesis", unixSeconds, number)
	}
	if number > math.MaxUint32 {
		return 0, fmt.Errorf("timestamp %d maps to block %d, beyond the runtime's u32 BlockNumber", unixSeconds, number)
	}
	return uint32(number), nil
}

// convertSettlementPeriod converts one accepted evidence period's Unix
// seconds to on-chain BlockNumbers and applies design §3.3's
// pre-submission checks: onchain_end >= onchain_start and the span within
// EscrowMaxMeteringPeriod. Both checks are formality-tight -- the
// off-chain acceptance already bounds the period (<= 3600 s) and orders
// it -- but failing before the transaction is wasted is the point.
func convertSettlementPeriod(anchor finalizedAnchor, periodStart, periodEnd time.Time) (uint32, uint32, error) {
	start, err := unixSecondsToBlockNumber(anchor, periodStart.Unix())
	if err != nil {
		return 0, 0, fmt.Errorf("period_start: %w", err)
	}
	end, err := unixSecondsToBlockNumber(anchor, periodEnd.Unix())
	if err != nil {
		return 0, 0, fmt.Errorf("period_end: %w", err)
	}
	if end < start {
		return 0, 0, fmt.Errorf("converted period [%d, %d] is inverted", start, end)
	}
	if uint64(end)-uint64(start) > uint64(escrowMaxMeteringPeriodBlocks) {
		return 0, 0, fmt.Errorf("converted period span %d exceeds EscrowMaxMeteringPeriod (%d blocks)",
			uint64(end)-uint64(start), escrowMaxMeteringPeriodBlocks)
	}
	return start, end, nil
}

// finalizedBlockAnchor reads the finalized head's header (block number)
// and pallet_timestamp's Now storage at that head (u64 little-endian
// milliseconds -- the runtime's Moment type, MinimumPeriod 1500 in the
// same unit), giving the (N0, T0) pair design §3.3's mapping anchors on.
// Fails closed on any unreadable piece: a missing anchor must never
// degrade into a guessed one.
func (r *Registrar) finalizedBlockAnchor(ctx context.Context) (finalizedAnchor, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return finalizedAnchor{}, err
	}
	header, err := r.rpc.HeaderAt(ctx, head)
	if err != nil {
		return finalizedAnchor{}, err
	}
	number, err := header.BlockNumber()
	if err != nil {
		return finalizedAnchor{}, err
	}
	timestampKey := "0x" + hex.EncodeToString(append(twox128([]byte("Timestamp")), twox128([]byte("Now"))...))
	value, found, err := r.rpc.Storage(ctx, timestampKey, head)
	if err != nil {
		return finalizedAnchor{}, err
	}
	if !found || len(value) != 8 {
		return finalizedAnchor{}, fmt.Errorf("pallet_timestamp Now storage at finalized head %s is missing or malformed", head)
	}
	return finalizedAnchor{blockNumber: number, timestamp: time.UnixMilli(int64(binary.LittleEndian.Uint64(value))).UTC()}, nil
}

// onchainEscrow is the decoded pallet-escrow EscrowRecord the relay needs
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
	// settled_at for settled-never-disputed escrows. The relay does not
	// read it today (settle_provider_reward reads it on-chain); it is
	// decoded so the strict layout check stays exact.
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
// was never funded, or never existed) -- a state the relay must handle,
// not an error.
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

// EscrowSettlement mirrors one escrow_settlements row (migration 000025).
type EscrowSettlement struct {
	SettlementID string
	LeaseID      int64
	Sequence     int64
	EvidenceID   string
	Kind         string
	PeriodStart  time.Time
	PeriodEnd    time.Time
	ChargeTotal  int64
	OnchainStart *int64
	OnchainEnd   *int64
	Status       string
	TxHash       []byte
	BlockNumber  *int64
	BlockHash    []byte
	Attempts     int
	LastError    *string
}

// settlementEvidence is the immutable metering_evidence payload a claimed
// settlement encodes: the Agent's signature plus the fields the on-chain
// canonical signing layout covers (#234) -- workload_id and the signed
// Unix-second period included -- and the usage counters the on-chain
// compute_charge multiplies by the escrow's committed price.
type settlementEvidence struct {
	WorkloadID            string
	LeaseID               int64
	Sequence              int64
	Signature             []byte
	CPUCoreSeconds        int64
	RAMMBSeconds          int64
	StorageGBSeconds      int64
	NetworkEgressMB       int64
	NetworkIngressMB      int64
	GPUSeconds            int64
	MeteringSchemaVersion int32
	FinalStatement        bool
}

// claimedSettlement is a claimed outbox row joined with its evidence.
type claimedSettlement struct {
	Settlement EscrowSettlement
	Evidence   settlementEvidence
}

// settlementStore is the outbox's database surface. Every transition is
// a guarded single UPDATE (status='submitting' required, so a worker that
// lost its row to a stale-claim sweep can never overwrite a row another
// owner has moved on), and every guarded write checks RowsAffected --
// zero means "this worker no longer owns the row" (errRowNoLongerClaimed)
// and the worker stops touching it.
type settlementStore struct{ pool *pgxpool.Pool }

const settlementColumns = `settlement_id, lease_id, sequence, evidence_id, kind, period_start, period_end,
	charge_total, onchain_start, onchain_end, status, tx_hash, block_number, block_hash, attempts,
	last_error, created_at, updated_at`

// claimQueued atomically claims up to limit queued rows
// (FOR UPDATE SKIP LOCKED -- two Control Plane instances can never claim
// the same row), marking them submitting and bumping attempts. Rows
// claimed at least once respect a backoff floor on updated_at, plus up to
// half the backoff of random jitter so retries from several rows do not all
// come due in the same poll (attempts=0 rows are always immediately claimable).
func (s *settlementStore) claimQueued(ctx context.Context, limit int, backoff time.Duration) ([]claimedSettlement, error) {
	rows, err := s.pool.Query(ctx, `
		WITH candidate AS (
			SELECT settlement_id FROM escrow_settlements
			WHERE status = $1
			  AND (attempts = 0 OR updated_at <= now() - $2::bigint * interval '1 microsecond' - random() * $5::bigint * interval '1 microsecond')
			  -- The closing settlement ends the escrow, so it waits for the
			  -- lease's earlier periods to leave the queue.
			  AND (kind <> $6 OR NOT EXISTS (
				SELECT 1 FROM escrow_settlements AS earlier
				WHERE earlier.lease_id = escrow_settlements.lease_id
				  AND earlier.sequence < escrow_settlements.sequence
				  AND earlier.status IN ($1, $4)))
			ORDER BY created_at
			FOR UPDATE SKIP LOCKED
			LIMIT $3
		)
		UPDATE escrow_settlements AS es
		SET status = $4, attempts = es.attempts + 1, updated_at = now()
		FROM candidate
		WHERE es.settlement_id = candidate.settlement_id
		RETURNING es.settlement_id, es.lease_id, es.sequence, es.evidence_id, es.kind, es.period_start,
		          es.period_end, es.charge_total, es.onchain_start, es.onchain_end, es.status, es.tx_hash,
		          es.block_number, es.block_hash, es.attempts, es.last_error, es.created_at, es.updated_at`,
		settlementStatusQueued, backoff.Microseconds(), limit, settlementStatusSubmitting, (backoff / 2).Microseconds(), settlementKindTerminal)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var claimed []claimedSettlement
	for rows.Next() {
		var settlement EscrowSettlement
		var createdAt, updatedAt time.Time
		if err := rows.Scan(
			&settlement.SettlementID, &settlement.LeaseID, &settlement.Sequence, &settlement.EvidenceID,
			&settlement.Kind, &settlement.PeriodStart, &settlement.PeriodEnd, &settlement.ChargeTotal,
			&settlement.OnchainStart, &settlement.OnchainEnd, &settlement.Status, &settlement.TxHash,
			&settlement.BlockNumber, &settlement.BlockHash, &settlement.Attempts, &settlement.LastError,
			&createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		claimed = append(claimed, claimedSettlement{Settlement: settlement})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for index := range claimed {
		evidence, err := s.evidenceFor(ctx, claimed[index].Settlement.EvidenceID)
		if err != nil {
			return nil, err
		}
		claimed[index].Evidence = evidence
	}
	return claimed, nil
}

// evidenceFor reads the immutable evidence payload behind a claimed row.
// The lease_id/sequence equality assertion lives in buildOnchainSummary;
// a missing evidence row fails the claim (the FK makes it unreachable in
// practice -- defense in depth).
func (s *settlementStore) evidenceFor(ctx context.Context, evidenceID string) (settlementEvidence, error) {
	var evidence settlementEvidence
	err := s.pool.QueryRow(ctx, `
		SELECT workload_id, lease_id, sequence, signature, total_cpu_core_seconds, total_ram_mb_seconds,
		       total_storage_gb_seconds, total_network_egress_mb, total_network_ingress_mb, total_gpu_seconds,
		       metering_schema_version, final_statement
		FROM metering_evidence
		WHERE evidence_id = $1`, evidenceID).
		Scan(&evidence.WorkloadID, &evidence.LeaseID, &evidence.Sequence, &evidence.Signature, &evidence.CPUCoreSeconds,
			&evidence.RAMMBSeconds, &evidence.StorageGBSeconds, &evidence.NetworkEgressMB,
			&evidence.NetworkIngressMB, &evidence.GPUSeconds, &evidence.MeteringSchemaVersion, &evidence.FinalStatement)
	if errors.Is(err, pgx.ErrNoRows) {
		return settlementEvidence{}, fmt.Errorf("settlement references missing evidence %s", evidenceID)
	}
	return evidence, err
}

// maxAcceptedSequence returns the highest sequence this lease already has
// settled or superseded in the outbox (design §3.3's "sequence > last
// accepted sequence for this lease per the outbox" pre-submission check).
// max() over zero matching rows is NULL (the aggregate always returns
// exactly one row), so the scan target is a nullable int64.
func (s *settlementStore) maxAcceptedSequence(ctx context.Context, leaseID int64) (int64, bool, error) {
	var sequence *int64
	if err := s.pool.QueryRow(ctx, `
		SELECT max(sequence) FROM escrow_settlements
		WHERE lease_id = $1 AND status IN ($2, $3)`,
		leaseID, settlementStatusFinalized, settlementStatusSuperseded).Scan(&sequence); err != nil {
		return 0, false, err
	}
	if sequence == nil {
		return 0, false, nil
	}
	return *sequence, true, nil
}

// execGuarded runs a status='submitting'-guarded UPDATE and reports
// whether the row was still claimed by this worker.
func (s *settlementStore) execGuarded(ctx context.Context, query string, args ...any) error {
	result, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return errRowNoLongerClaimed
	}
	return nil
}

// setStatus moves a submitting row to a terminal status.
func (s *settlementStore) setStatus(ctx context.Context, id, status, note string) error {
	return s.execGuarded(ctx, `
		UPDATE escrow_settlements
		SET status = $2, last_error = $3, updated_at = now()
		WHERE settlement_id = $1 AND status = $4`,
		id, status, note, settlementStatusSubmitting)
}

// holdQueued returns a row to queued WITHOUT consuming its attempt
// budget: the claim's increment is undone, but never below one. A row that
// reached 'submitting' has already used an attempt, so a hold must not reset
// the count to zero. Zero would make the row claimable on every poll, skipping
// the backoff floor (attempts=0 rows are always claimable). A disputed escrow
// can become settleable again once resolve_dispute lands, so the hold keeps the
// row's earlier attempts (design §3.6).
func (s *settlementStore) holdQueued(ctx context.Context, id, note string) error {
	return s.execGuarded(ctx, `
		UPDATE escrow_settlements
		SET status = $2, attempts = CASE WHEN attempts > 1 THEN attempts - 1 ELSE attempts END,
		    last_error = $3, updated_at = now()
		WHERE settlement_id = $1 AND status = $4`,
		id, settlementStatusQueued, note, settlementStatusSubmitting)
}

// requeue returns a submitting row to queued, keeping its attempt count
// (the backoff floor keys off attempts > 0).
func (s *settlementStore) requeue(ctx context.Context, id, note string) error {
	return s.execGuarded(ctx, `
		UPDATE escrow_settlements
		SET status = $2, last_error = $3, updated_at = now()
		WHERE settlement_id = $1 AND status = $4`,
		id, settlementStatusQueued, note, settlementStatusSubmitting)
}

// recordConversion persists the unix -> block conversion as soon as it
// succeeds (design §3.2: onchain_start/onchain_end are "filled at
// conversion time, nullable until submitted").
func (s *settlementStore) recordConversion(ctx context.Context, id string, start, end uint32) error {
	return s.execGuarded(ctx, `
		UPDATE escrow_settlements
		SET onchain_start = $2, onchain_end = $3, updated_at = now()
		WHERE settlement_id = $1 AND status = $4`,
		id, int64(start), int64(end), settlementStatusSubmitting)
}

// recordSubmission persists the hash of the extrinsic as soon as the pool
// accepts it, before any wait. A crash or a timed-out wait then leaves the
// hash on the row, so the next attempt can find the earlier extrinsic.
func (s *settlementStore) recordSubmission(ctx context.Context, id string, txHash []byte) error {
	return s.execGuarded(ctx, `
		UPDATE escrow_settlements
		SET tx_hash = $2, updated_at = now()
		WHERE settlement_id = $1 AND status = $3`,
		id, txHash, settlementStatusSubmitting)
}

// recordInclusion persists the block that included our extrinsic once
// the relay has located it (still submitting: inclusion is not
// finality).
func (s *settlementStore) recordInclusion(ctx context.Context, id string, txHash []byte, blockNumber uint64, blockHash []byte) error {
	return s.execGuarded(ctx, `
		UPDATE escrow_settlements
		SET tx_hash = $2, block_number = $3, block_hash = $4, updated_at = now()
		WHERE settlement_id = $1 AND status = $5`,
		id, txHash, int64(blockNumber), blockHash, settlementStatusSubmitting)
}

// heartbeat keeps a live worker's row from being swept by another
// instance's stale-claim requeue while it is still legitimately waiting
// on inclusion/finality.
func (s *settlementStore) heartbeat(ctx context.Context, id string) error {
	return s.execGuarded(ctx, `
		UPDATE escrow_settlements SET updated_at = now()
		WHERE settlement_id = $1 AND status = $2`,
		id, settlementStatusSubmitting)
}

// requeueStaleSubmitting recovers rows a crashed worker left in
// submitting: design §3.2's schema has no claim-expiry column, so the
// claim's updated_at stamp (refreshed by heartbeat) is the liveness
// signal. olderThan must exceed the relay's row deadline so a live
// worker can never be swept mid-row.
//
// The swept row's updated_at is reset to its staleness threshold in the
// past (not to now()): the row has ALREADY waited olderThan for a worker
// that died, so the claim's backoff floor must not pace it a second
// time -- any Backoff <= olderThan leaves it immediately claimable.
func (s *settlementStore) requeueStaleSubmitting(ctx context.Context, olderThan time.Duration) (int64, error) {
	result, err := s.pool.Exec(ctx, `
		UPDATE escrow_settlements
		SET status = $2, last_error = $3, updated_at = now() - $1::interval
		WHERE status = $4 AND updated_at <= now() - $1::interval`,
		olderThan.String(), settlementStatusQueued,
		"relay worker stopped heartbeating this row; requeued as a stale claim",
		settlementStatusSubmitting)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected(), nil
}

// SettlementRelayConfig tunes the relay. Zero values take the design's
// defaults; negative values are rejected.
type SettlementRelayConfig struct {
	PollInterval time.Duration
	RowDeadline  time.Duration
	StaleAfter   time.Duration
	Backoff      time.Duration
	MaxAttempts  int
	MaxInFlight  int
}

func (c SettlementRelayConfig) withDefaults() (SettlementRelayConfig, error) {
	cfg := c
	if cfg.PollInterval == 0 {
		cfg.PollInterval = defaultSettlementPollInterval
	}
	if cfg.PollInterval < 0 {
		return SettlementRelayConfig{}, errors.New("settlement relay PollInterval must not be negative")
	}
	if cfg.RowDeadline == 0 {
		cfg.RowDeadline = defaultSettlementRowDeadline
	}
	if cfg.RowDeadline < 0 {
		return SettlementRelayConfig{}, errors.New("settlement relay RowDeadline must not be negative")
	}
	if cfg.StaleAfter == 0 {
		cfg.StaleAfter = defaultSettlementStaleAfter
	}
	if cfg.StaleAfter < 0 {
		return SettlementRelayConfig{}, errors.New("settlement relay StaleAfter must not be negative")
	}
	if cfg.Backoff == 0 {
		cfg.Backoff = defaultSettlementBackoff
	}
	if cfg.Backoff < 0 {
		return SettlementRelayConfig{}, errors.New("settlement relay Backoff must not be negative")
	}
	if cfg.MaxAttempts == 0 {
		cfg.MaxAttempts = defaultSettlementMaxAttempts
	}
	if cfg.MaxAttempts < 0 {
		return SettlementRelayConfig{}, errors.New("settlement relay MaxAttempts must not be negative")
	}
	if cfg.MaxInFlight == 0 {
		cfg.MaxInFlight = defaultSettlementMaxInFlight
	}
	if cfg.MaxInFlight < 0 {
		return SettlementRelayConfig{}, errors.New("settlement relay MaxInFlight must not be negative")
	}
	if cfg.StaleAfter <= cfg.RowDeadline {
		return SettlementRelayConfig{}, errors.New("settlement relay StaleAfter must exceed RowDeadline (a live worker must never be swept mid-row)")
	}
	return cfg, nil
}

// SettlementRelay is the outbox-driven settlement worker (design §3.1's
// "Relay worker (Slice 1)"). It is deliberately disabled-until-wired:
// nothing in the Control Plane constructs one yet (the runner wiring is
// the main thread's, outside this slice's file boundary), so no existing
// deployment changes behavior until it is opted in.
type SettlementRelay struct {
	store     *settlementStore
	registrar *Registrar
	cfg       SettlementRelayConfig

	// submitMu serializes nonce-read + submitSigned across the relay's
	// concurrent lease groups: two submissions reading the same finalized
	// nonce would produce two extrinsics with one nonce, and the pool
	// would reject the second (1012/1014).
	submitMu sync.Mutex

	// onDegraded is the slice-2 hook: called when a confirmed settlement
	// leaves its lease's escrow Degraded. Nil in slice 1 -- detection is
	// logged; the orchestrator's PAYMENT_FUNDS_EXHAUSTED response is
	// slice 2's job.
	onDegraded func(leaseID uint64)
}

// NewSettlementRelay validates the config (defaults applied) and builds
// the relay. The pool must already have migrations applied (000025).
func NewSettlementRelay(pool *pgxpool.Pool, registrar *Registrar, config SettlementRelayConfig) (*SettlementRelay, error) {
	if pool == nil {
		return nil, errors.New("settlement relay requires a Postgres pool")
	}
	if registrar == nil {
		return nil, errors.New("settlement relay requires a Registrar")
	}
	cfg, err := config.withDefaults()
	if err != nil {
		return nil, err
	}
	return &SettlementRelay{
		store:     &settlementStore{pool: pool},
		registrar: registrar,
		cfg:       cfg,
	}, nil
}

// Run processes settlement batches until ctx is canceled: each batch
// sweeps stale claims, claims up to MaxInFlight queued rows, re-reads
// the conversion anchor once (design §3.3), and processes the rows
// grouped by lease -- at most one in-flight settlement per lease (J7),
// lease groups processed sequentially within the batch (the claim limit
// is the global bound). Returns ctx.Err() on shutdown; per-row errors
// are logged and persisted to the row, never fatal to the worker.
func (r *SettlementRelay) Run(ctx context.Context) error {
	r.runBatch(ctx)
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			r.runBatch(ctx)
		}
	}
}

func (r *SettlementRelay) runBatch(ctx context.Context) {
	if requeued, err := r.store.requeueStaleSubmitting(ctx, r.cfg.StaleAfter); err != nil {
		slog.Error("settlement relay: stale-claim sweep failed", "error", err)
	} else if requeued > 0 {
		slog.Warn("settlement relay: requeued stale submitting rows", "count", requeued)
	}

	claimed, err := r.store.claimQueued(ctx, r.cfg.MaxInFlight, r.cfg.Backoff)
	if err != nil {
		slog.Error("settlement relay: claim failed", "error", err)
		return
	}
	if len(claimed) == 0 {
		return
	}

	anchor, err := r.registrar.finalizedBlockAnchor(ctx)
	if err != nil {
		// Transient: put the claimed rows straight back so the next
		// batch retries them without waiting for the stale sweep.
		slog.Error("settlement relay: finalized anchor read failed; requeuing claimed rows", "error", err)
		for _, settlement := range claimed {
			if requeueErr := r.store.requeue(ctx, settlement.Settlement.SettlementID, "anchor read failed before submission"); requeueErr != nil && !errors.Is(requeueErr, errRowNoLongerClaimed) {
				slog.Error("settlement relay: requeue after anchor failure failed", "settlement_id", settlement.Settlement.SettlementID, "error", requeueErr)
			}
		}
		return
	}

	for _, group := range groupSettlementsByLease(claimed) {
		r.processLeaseGroup(ctx, group, anchor)
	}
}

// processLeaseGroup processes one lease's rows strictly sequentially
// (J7's "at most 1 in-flight tx per lease", which also keeps the chain's
// per-lease sequence order aligned with the relay's submission order).
func (r *SettlementRelay) processLeaseGroup(ctx context.Context, group []claimedSettlement, anchor finalizedAnchor) {
	for _, settlement := range group {
		if err := ctx.Err(); err != nil {
			return
		}
		if _, err := r.processSettlement(ctx, settlement, anchor); err != nil {
			slog.Error("settlement relay: row processing failed",
				"settlement_id", settlement.Settlement.SettlementID,
				"lease_id", settlement.Settlement.LeaseID,
				"sequence", settlement.Settlement.Sequence,
				"error", err)
		}
	}
}

// groupSettlementsByLease groups claimed rows by lease, preserving
// created_at order within a lease and first-appearance order across
// leases.
func groupSettlementsByLease(claimed []claimedSettlement) [][]claimedSettlement {
	var groups [][]claimedSettlement
	byLease := make(map[int64]int)
	for _, settlement := range claimed {
		index, seen := byLease[settlement.Settlement.LeaseID]
		if !seen {
			index = len(groups)
			byLease[settlement.Settlement.LeaseID] = index
			groups = append(groups, nil)
		}
		groups[index] = append(groups[index], settlement)
	}
	return groups
}

// settlementOutcome classifies where a processed row ended up; returned
// for tests and for the log line, never used to drive money movement.
type settlementOutcome string

const (
	outcomeFinalized      settlementOutcome = "finalized"
	outcomeSuperseded     settlementOutcome = "superseded"
	outcomeHeldQueued     settlementOutcome = "held_queued"
	outcomeRequeued       settlementOutcome = "requeued"
	outcomeFailedTerminal settlementOutcome = "failed_terminal"
)

// processSettlement drives one claimed row through the full lifecycle:
// conversion, pre-submission checks, direct-signed submission (J6),
// inclusion scan, finality gate, and storage-based confirmation. Every
// exit path persists a status transition; the returned outcome is what
// the row's status now is.
func (r *SettlementRelay) processSettlement(ctx context.Context, claimed claimedSettlement, anchor finalizedAnchor) (settlementOutcome, error) {
	settlement := claimed.Settlement
	rowCtx, cancel := context.WithTimeout(ctx, r.cfg.RowDeadline)
	defer cancel()

	outcome, err := r.processSettlementRow(rowCtx, claimed, anchor)
	if err != nil && errors.Is(err, context.DeadlineExceeded) {
		// A slow chain must not kill a row: back to queued, attempts
		// retained, and the bounded-attempt rule still applies on the
		// next claim. The requeue uses the PARENT ctx -- rowCtx is the
		// thing that just expired.
		if requeueErr := r.store.requeue(ctx, settlement.SettlementID, "relay deadline exceeded before confirmation"); requeueErr != nil && !errors.Is(requeueErr, errRowNoLongerClaimed) {
			return outcomeRequeued, errors.Join(err, requeueErr)
		}
		slog.Warn("settlement relay: row deadline exceeded, requeued",
			"settlement_id", settlement.SettlementID, "lease_id", settlement.LeaseID)
		return outcomeRequeued, nil
	}
	return outcome, err
}

// processSettlementRow is processSettlement's body, kept separate so the
// deadline handling above has exactly one home.
func (r *SettlementRelay) processSettlementRow(ctx context.Context, claimed claimedSettlement, anchor finalizedAnchor) (settlementOutcome, error) {
	settlement := claimed.Settlement
	evidence := claimed.Evidence

	// Design §3.3's pre-submission checks, all before any transaction is
	// wasted. lease_id/sequence come from positive bigint columns; the
	// u64 fit check is the design's named formality, kept anyway.
	if settlement.LeaseID <= 0 || settlement.LeaseID > math.MaxInt64 {
		return r.failRow(ctx, settlement, fmt.Sprintf("lease_id %d cannot address an on-chain lease", settlement.LeaseID))
	}
	if settlement.Sequence <= 0 {
		return r.failRow(ctx, settlement, fmt.Sprintf("sequence %d is not positive", settlement.Sequence))
	}
	leaseID := uint64(settlement.LeaseID)

	start, end, err := convertSettlementPeriod(anchor, settlement.PeriodStart, settlement.PeriodEnd)
	if err != nil {
		// Conversion failures are deterministic given fixed period values
		// (inverted span, over-bound, pre-genesis, beyond u32): no retry
		// can fix them, so they are failed_terminal, operator-visible.
		return r.failRow(ctx, settlement, "conversion: "+err.Error())
	}
	if err := r.store.recordConversion(ctx, settlement.SettlementID, start, end); err != nil {
		return outcomeRequeued, err
	}

	// Outbox-side ordering check (design §3.3): a sequence the outbox
	// already settled or superseded for this lease can never be accepted
	// again.
	maxSequence, found, err := r.store.maxAcceptedSequence(ctx, settlement.LeaseID)
	if err != nil {
		return outcomeRequeued, err
	}
	if found && settlement.Sequence <= maxSequence {
		return r.supersedeRow(ctx, settlement,
			fmt.Sprintf("outbox already holds sequence %d for this lease", maxSequence))
	}

	// Chain-side pre-read: the escrow is the authority on what it has
	// already accepted. This is what classifies the deterministic replay
	// case (another relayer settled it, or our own pre-reorg inclusion
	// survived) as superseded before wasting a transaction.
	escrow, escrowFound, err := r.registrar.finalizedEscrow(ctx, leaseID)
	if err != nil {
		return outcomeRequeued, err
	}
	if escrowFound {
		if outcome, handled, err := r.classifyPreSubmittedEscrow(ctx, settlement, escrow); err != nil {
			return outcome, err
		} else if handled {
			return outcome, nil
		}
	}

	summary, err := buildOnchainSummary(settlement, evidence)
	if err != nil {
		return r.failRow(ctx, settlement, err.Error())
	}
	call, err := encodeSettlementCall(settlement.Kind, leaseID, summary)
	if err != nil {
		return r.failRow(ctx, settlement, err.Error())
	}

	// Direct signed call (design J6): stream_settle/complete_and_payout
	// are ensure_signed, so the bridge account is the origin -- the call
	// goes to submitSigned UNWRAPPED, with no sudo wrapper (wrapping would
	// widen the sudo surface for no benefit; the existing sudo-wrapped
	// registrar calls exist because those origins ARE sudo-gated).
	//
	// The head height is captured BEFORE submission and handed to
	// waitForInclusion as its scan floor: a block produced before the
	// submission cannot contain the extrinsic, so every block that can
	// sits at or above this height + 1. Reading the head only inside the
	// wait loop would race a block sealed between submission and the
	// loop's first read.
	head, err := r.registrar.rpc.LatestHeader(ctx)
	if err != nil {
		return r.requeueRow(ctx, settlement, "head read before submission failed: "+err.Error())
	}
	scanFloor, err := head.BlockNumber()
	if err != nil {
		return r.requeueRow(ctx, settlement, "head read before submission failed: "+err.Error())
	}
	// The nonce is read from finalized state, which stays stale until this
	// submission is finalized. Holding the Registrar's nonce mutex from the
	// read through finality keeps any other submission (another relay batch
	// or a Registrar call) from reusing the nonce. Released when this row ends.
	if err := r.registrar.lock(ctx); err != nil {
		return r.requeueRow(ctx, settlement, "nonce mutex not acquired: "+err.Error())
	}
	defer r.registrar.mu.Unlock()

	txHash, err := r.submitSettlementCall(ctx, call)
	if err != nil {
		// Pool/RPC rejections are transient-or-bounded: back to queued
		// with the attempt already spent; the bounded-attempt rule
		// terminates anything hopeless.
		return r.requeueRow(ctx, settlement, "submission failed: "+err.Error())
	}

	if err := r.store.recordSubmission(ctx, settlement.SettlementID, txHash[:]); err != nil {
		return r.requeueRow(ctx, settlement, "submission hash not recorded: "+err.Error())
	}

	inclusionNumber, inclusionHash, err := r.waitForInclusion(ctx, settlement, txHash, scanFloor)
	if err != nil {
		if errors.Is(err, errRowNoLongerClaimed) {
			return outcomeRequeued, err
		}
		return r.requeueRow(ctx, settlement, "inclusion not confirmed: "+err.Error())
	}
	if err := r.store.recordInclusion(ctx, settlement.SettlementID, txHash[:], inclusionNumber, inclusionHash[:]); err != nil {
		return outcomeRequeued, err
	}

	if err := r.waitForFinality(ctx, settlement, inclusionNumber, inclusionHash); err != nil {
		if errors.Is(err, errInclusionReorged) {
			// Design §3.9: the recorded inclusion is no longer canonical
			// at its height -- it was reverted. Back to queued with
			// attempts retained; resubmission with a fresh nonce. Double
			// payment is impossible across the reorg because the chain's
			// sequence dedupe rejects a resubmission whose original
			// inclusion survived on the winning fork.
			return r.requeueRow(ctx, settlement, "inclusion block was reorged out; resubmitting")
		}
		if errors.Is(err, errRowNoLongerClaimed) {
			return outcomeRequeued, err
		}
		return r.requeueRow(ctx, settlement, "finality not confirmed: "+err.Error())
	}

	return r.confirmSettlement(ctx, settlement, leaseID)
}

// errInclusionReorged marks "the block that included our extrinsic is no
// longer canonical at its height" -- design §3.9's reorg signal.
var errInclusionReorged = errors.New("inclusion block is no longer canonical")

// classifyPreSubmittedEscrow applies the chain-side pre-read. handled
// true means the row reached a terminal/hold decision here and must not
// be submitted.
func (r *SettlementRelay) classifyPreSubmittedEscrow(
	ctx context.Context,
	settlement EscrowSettlement,
	escrow onchainEscrow,
) (settlementOutcome, bool, error) {
	if escrow.LastEvidenceSequence >= uint64(settlement.Sequence) {
		outcome, err := r.supersedeRow(ctx, settlement, fmt.Sprintf(
			"escrow already accepted sequence %d (>= this row's %d)", escrow.LastEvidenceSequence, settlement.Sequence))
		return outcome, true, err
	}
	switch escrow.State {
	case escrowStateDisputed:
		// Design §3.6: a disputed escrow holds settlement rows queued
		// with a backoff -- resolve_dispute is EnsureRoot-gated and never
		// automated by the CP, so the row waits, visibly, not doomed.
		outcome, err := r.holdRow(ctx, settlement, "escrow is Disputed; settlement held until dispute resolution (design §3.6)")
		return outcome, true, err
	case escrowStateCompleted, escrowStateRefunded, escrowStateDegraded:
		outcome, err := r.supersedeRow(ctx, settlement, fmt.Sprintf(
			"escrow already in terminal state %s; nothing left to settle", escrow.stateName()))
		return outcome, true, err
	default:
		return "", false, nil
	}
}

// buildOnchainSummary assembles the SCALE argument tuple from the
// accepted evidence. Every widening is range-checked: the evidence
// columns are bigints (range-checked at insertion by metering's own
// checkBigintRange), the schema version must fit the pallet's u16, the
// workload_id must fit the pallet's BoundedVec bound (#234), and the
// period -- carried as the Agent's signed Unix seconds since #234, NOT
// as converted block numbers -- must be non-negative and ordered to
// convert to u64. The signature is carried verbatim: it covers exactly
// these fields under the off-chain canonical layout the pallet now
// verifies.
func buildOnchainSummary(settlement EscrowSettlement, evidence settlementEvidence) (OnchainMeteringSummary, error) {
	if evidence.LeaseID != settlement.LeaseID || evidence.Sequence != settlement.Sequence {
		return OnchainMeteringSummary{}, fmt.Errorf(
			"evidence row (lease %d, sequence %d) does not match the settlement row (lease %d, sequence %d)",
			evidence.LeaseID, evidence.Sequence, settlement.LeaseID, settlement.Sequence)
	}
	// The chain accepts a final statement only on complete_and_payout and a
	// periodic one only on stream_settle (ADR-029 Amendment 1). The flag is
	// signed, so a mismatch cannot be fixed here.
	if evidence.FinalStatement != (settlement.Kind == settlementKindTerminal) {
		return OnchainMeteringSummary{}, fmt.Errorf(
			"settlement kind %q does not match evidence final_statement=%t", settlement.Kind, evidence.FinalStatement)
	}
	if len(evidence.Signature) != ed25519.SignatureSize {
		return OnchainMeteringSummary{}, fmt.Errorf("evidence signature is %d bytes, want %d", len(evidence.Signature), ed25519.SignatureSize)
	}
	if evidence.MeteringSchemaVersion < 0 || evidence.MeteringSchemaVersion > math.MaxUint16 {
		return OnchainMeteringSummary{}, fmt.Errorf("metering schema version %d does not fit the pallet's u16", evidence.MeteringSchemaVersion)
	}
	if len(evidence.WorkloadID) == 0 || len(evidence.WorkloadID) > maxOnchainWorkloadIDLen {
		return OnchainMeteringSummary{}, fmt.Errorf(
			"evidence workload_id %q does not fit the pallet's 1..=%d byte bound",
			evidence.WorkloadID, maxOnchainWorkloadIDLen)
	}
	periodStart := settlement.PeriodStart.Unix()
	periodEnd := settlement.PeriodEnd.Unix()
	if periodStart < 0 || periodEnd < 0 {
		return OnchainMeteringSummary{}, fmt.Errorf("evidence period [%d, %d] predates the Unix epoch", periodStart, periodEnd)
	}
	if periodEnd < periodStart {
		return OnchainMeteringSummary{}, fmt.Errorf("evidence period [%d, %d] is inverted", periodStart, periodEnd)
	}
	counters := []int64{
		evidence.CPUCoreSeconds, evidence.RAMMBSeconds, evidence.StorageGBSeconds,
		evidence.NetworkEgressMB, evidence.NetworkIngressMB, evidence.GPUSeconds,
	}
	encoded := make([]uint64, len(counters))
	for index, counter := range counters {
		if counter < 0 {
			return OnchainMeteringSummary{}, fmt.Errorf("usage counter %d is negative", index)
		}
		encoded[index] = uint64(counter)
	}
	var signature [64]byte
	copy(signature[:], evidence.Signature)
	return OnchainMeteringSummary{
		WorkloadID:            evidence.WorkloadID,
		LeaseID:               uint64(settlement.LeaseID),
		Sequence:              uint64(settlement.Sequence),
		PeriodStart:           uint64(periodStart),
		PeriodEnd:             uint64(periodEnd),
		CPUCoreSeconds:        encoded[0],
		RAMMBSeconds:          encoded[1],
		StorageGBSeconds:      encoded[2],
		NetworkEgressMB:       encoded[3],
		NetworkIngressMB:      encoded[4],
		GPUSeconds:            encoded[5],
		FinalStatement:        evidence.FinalStatement,
		MeteringSchemaVersion: uint16(evidence.MeteringSchemaVersion),
		Signature:             signature,
	}, nil
}

func encodeSettlementCall(kind string, leaseID uint64, summary OnchainMeteringSummary) ([]byte, error) {
	switch kind {
	case settlementKindStream:
		return EncodeStreamSettleCall(leaseID, summary)
	case settlementKindTerminal:
		return EncodeCompleteAndPayoutCall(leaseID, summary)
	default:
		return nil, fmt.Errorf("%w %q", ErrUnsupportedSettlementKind, kind)
	}
}

// submitSettlementCall performs the version guard, genesis read, nonce read,
// and signed submission. The caller must hold the Registrar's nonce mutex (see
// processSettlementRow), so no other submission can read the same nonce. The
// version guard is the registrar's established fail-closed discipline (issue
// #123's failure mode).
func (r *SettlementRelay) submitSettlementCall(ctx context.Context, call []byte) ([32]byte, error) {
	version, err := r.registrar.rpc.RuntimeVersion(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return [32]byte{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.registrar.rpc.BlockHash(ctx, 0)
	if err != nil {
		return [32]byte{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return [32]byte{}, err
	}
	nonce, err := r.registrar.finalizedAccountNonce(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	return r.registrar.submitSigned(ctx, call, nonce, version, genesis)
}

// waitForInclusion scans the canonical chain forward for the block that
// included txHash, starting from scanFloor+1 (the head height captured
// immediately BEFORE submission: a block produced before the submission
// cannot contain the extrinsic, so every block that can sits above the
// floor). Returns the inclusion block's number and hash.
func (r *SettlementRelay) waitForInclusion(ctx context.Context, settlement EscrowSettlement, txHash [32]byte, scanFloor uint64) (uint64, [32]byte, error) {
	lastScanned := scanFloor
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()
	for {
		head, err := r.registrar.rpc.LatestHeader(ctx)
		if err != nil {
			return 0, [32]byte{}, err
		}
		headNumber, err := head.BlockNumber()
		if err != nil {
			return 0, [32]byte{}, err
		}
		for height := lastScanned + 1; height <= headNumber; height++ {
			blockHash, found, err := r.registrar.rpc.BlockHashAt(ctx, height)
			if err != nil {
				return 0, [32]byte{}, err
			}
			if !found {
				continue
			}
			block, err := r.registrar.rpc.Block(ctx, blockHash)
			if err != nil {
				return 0, [32]byte{}, err
			}
			for _, encoded := range block.Extrinsics {
				raw, err := decodeHex(encoded)
				if err != nil {
					return 0, [32]byte{}, fmt.Errorf("decode block %d extrinsic: %w", height, err)
				}
				if digest := blake2b.Sum256(raw); digest == txHash {
					hash, err := fixedHash(blockHash)
					if err != nil {
						return 0, [32]byte{}, err
					}
					slog.Info("settlement relay: extrinsic included",
						"settlement_id", settlement.SettlementID, "lease_id", settlement.LeaseID,
						"block_number", height, "block_hash", blockHash)
					return height, hash, nil
				}
			}
		}
		lastScanned = headNumber
		if err := r.store.heartbeat(ctx, settlement.SettlementID); err != nil {
			return 0, [32]byte{}, err
		}
		select {
		case <-ctx.Done():
			return 0, [32]byte{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// waitForFinality gates on GRANDPA finality of the recorded inclusion
// (design §3.9): finalized once the finalized head is at or past the
// inclusion height AND the canonical block at that height is still the
// recorded hash. A finalized chain is a prefix of the canonical chain,
// so those two conditions together prove the recorded block is itself
// finalized. A canonical-hash mismatch at the recorded height means the
// inclusion was reorged out (errInclusionReorged).
//
// The two reads are ordered finalized-head-first (#259): heights at or
// below the finalized head are immutable, so reading the canonical hash
// only AFTER the finalized head covers the inclusion height means the
// hash read cannot straddle a reorg. The reverse order (the pre-#259
// code read the canonical hash first) is a two-read TOCTOU: a fork
// switch plus finalization landing between the reads pairs the old
// fork's matching canonical hash with the new fork's finalized number
// and would confirm a reorged-out inclusion as finalized. The canonical
// hash read kept in the not-yet-final branch is only a reorg detector
// (a visible reorg requeues promptly); it can never confirm finality,
// because the finalized head is below the inclusion height there.
func (r *SettlementRelay) waitForFinality(ctx context.Context, settlement EscrowSettlement, inclusionNumber uint64, inclusionHash [32]byte) error {
	inclusionHashHex := "0x" + hex.EncodeToString(inclusionHash[:])
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()
	for {
		finalizedHead, err := r.registrar.rpc.FinalizedHead(ctx)
		if err != nil {
			return err
		}
		finalizedHeader, err := r.registrar.rpc.HeaderAt(ctx, finalizedHead)
		if err != nil {
			return err
		}
		finalizedNumber, err := finalizedHeader.BlockNumber()
		if err != nil {
			return err
		}

		canonical, found, err := r.registrar.rpc.BlockHashAt(ctx, inclusionNumber)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("inclusion height %d vanished from the canonical chain", inclusionNumber)
		}
		if canonical != inclusionHashHex {
			return fmt.Errorf("%w: recorded %s, canonical %s", errInclusionReorged, inclusionHashHex, canonical)
		}
		if finalizedNumber >= inclusionNumber {
			// The finalized head covers the inclusion height and the
			// canonical block there is still the recorded one: the
			// recorded block is itself finalized.
			slog.Info("settlement relay: inclusion finalized",
				"settlement_id", settlement.SettlementID, "lease_id", settlement.LeaseID,
				"block_number", inclusionNumber, "block_hash", inclusionHashHex)
			return nil
		}
		if err := r.store.heartbeat(ctx, settlement.SettlementID); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// confirmSettlement reads the escrow at the finalized head after the
// inclusion block is finalized and classifies the row. Storage-based,
// per this file's header comment: EscrowStreamed <=> sequence advanced;
// EscrowDegraded <=> state Degraded (the slice-2 hook fires there).
func (r *SettlementRelay) confirmSettlement(ctx context.Context, settlement EscrowSettlement, leaseID uint64) (settlementOutcome, error) {
	escrow, found, err := r.registrar.finalizedEscrow(ctx, leaseID)
	if err != nil {
		return outcomeRequeued, err
	}
	if !found {
		// The escrow cannot disappear once created; a missing record here
		// means the read raced something unexpected. Requeue (bounded)
		// rather than guess.
		return r.requeueRow(ctx, settlement, "escrow record missing at finalized head after inclusion")
	}
	if escrow.State == escrowStateDegraded {
		slog.Warn("settlement relay: lease escrow degraded (funds exhausted)",
			"settlement_id", settlement.SettlementID, "lease_id", leaseID,
			"cumulative_charged", escrow.CumulativeCharged, "max_charge", escrow.MaxCharge)
		if r.onDegraded != nil {
			r.onDegraded(leaseID)
		}
	}

	sequenceAdvanced := escrow.LastEvidenceSequence >= uint64(settlement.Sequence)
	if settlement.Kind == settlementKindTerminal {
		// J8: for a terminal settlement, an escrow that is already in a
		// terminal state means "nothing left to settle" -- the accrual is
		// fully settled, which is exactly the idempotent-terminal success
		// criterion demands. Whether our complete_and_payout did the
		// settling (sequence advanced, state Completed) or the escrow was
		// already terminal when our call landed (EscrowNotFunded), the
		// row's purpose is achieved.
		if sequenceAdvanced || escrow.State == escrowStateCompleted || escrow.State == escrowStateRefunded || escrow.State == escrowStateDegraded {
			note := "terminal settlement confirmed"
			if !sequenceAdvanced {
				note = fmt.Sprintf("escrow already in terminal state %s; idempotent terminal success (J8)", escrow.stateName())
			}
			return outcomeFinalized, r.store.setStatus(ctx, settlement.SettlementID, settlementStatusFinalized, note)
		}
	} else if sequenceAdvanced {
		note := "stream settlement confirmed on-chain"
		if escrow.State == escrowStateCompleted {
			note = "stream settlement confirmed; escrow completed (cap exactly exhausted)"
		}
		return outcomeFinalized, r.store.setStatus(ctx, settlement.SettlementID, settlementStatusFinalized, note)
	}

	// Not confirmed: the escrow is still Funded and this row's sequence
	// never advanced -- our submission's dispatch failed on-chain (or was
	// never the one that mattered). Classify by what the chain says now.
	switch escrow.State {
	case escrowStateDisputed:
		return r.holdRow(ctx, settlement,
			"escrow became Disputed before confirmation; settlement held (design §3.6)")
	case escrowStateCompleted, escrowStateRefunded, escrowStateDegraded:
		return r.supersedeRow(ctx, settlement, fmt.Sprintf(
			"escrow reached terminal state %s before this period could settle; nothing left to settle", escrow.stateName()))
	default:
		if settlement.Attempts >= r.cfg.MaxAttempts {
			return r.failRow(ctx, settlement, fmt.Sprintf(
				"settlement not confirmed on-chain after %d attempts (escrow state %s, last accepted sequence %d)",
				settlement.Attempts, escrow.stateName(), escrow.LastEvidenceSequence))
		}
		return r.requeueRow(ctx, settlement, fmt.Sprintf(
			"submission dispatched but not confirmed (escrow state %s); attempt %d of %d",
			escrow.stateName(), settlement.Attempts, r.cfg.MaxAttempts))
	}
}

func (r *SettlementRelay) supersedeRow(ctx context.Context, settlement EscrowSettlement, note string) (settlementOutcome, error) {
	slog.Info("settlement relay: row superseded (accrual already settled)",
		"settlement_id", settlement.SettlementID, "lease_id", settlement.LeaseID, "note", note)
	return outcomeSuperseded, r.store.setStatus(ctx, settlement.SettlementID, settlementStatusSuperseded, note)
}

func (r *SettlementRelay) holdRow(ctx context.Context, settlement EscrowSettlement, note string) (settlementOutcome, error) {
	slog.Info("settlement relay: row held queued",
		"settlement_id", settlement.SettlementID, "lease_id", settlement.LeaseID, "note", note)
	return outcomeHeldQueued, r.store.holdQueued(ctx, settlement.SettlementID, note)
}

func (r *SettlementRelay) requeueRow(ctx context.Context, settlement EscrowSettlement, note string) (settlementOutcome, error) {
	slog.Warn("settlement relay: row requeued",
		"settlement_id", settlement.SettlementID, "lease_id", settlement.LeaseID,
		"attempt", settlement.Attempts, "note", note)
	return outcomeRequeued, r.store.requeue(ctx, settlement.SettlementID, note)
}

func (r *SettlementRelay) failRow(ctx context.Context, settlement EscrowSettlement, note string) (settlementOutcome, error) {
	slog.Error("settlement relay: row failed terminally (operator action required)",
		"settlement_id", settlement.SettlementID, "lease_id", settlement.LeaseID, "note", note)
	return outcomeFailedTerminal, r.store.setStatus(ctx, settlement.SettlementID, settlementStatusFailedTerminal, note)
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
