// Package mailbox implements ADR-045 §4's delivery channel (issue #229
// slice 2) with ADR-045 Amendment 1's consumer-signed PutEnvelope (issue
// #300 item 1): the untrusted mailbox that carries workload-spec envelopes
// between a tenant and the chosen Provider Agent.
//
// # Why the channel needs no trust (ADR-045 §4, Amendment 1)
//
// The envelope is sealed to the provider's HPKE key with the lease- and
// chain-bound `info` (control-plane/internal/hybridkem), and the Agent
// verifies the spec against the finalized on-chain commitment before acting
// on it. A mailbox therefore can read nothing (ciphertext only), alter
// nothing undetected (AEAD + commitment check refuse any tampering), and
// its only power is to WITHHOLD -- which ADR-038's DeploymentTimeout
// already covers (the Agent's fail-closed abandonment). Amendment 1 closes
// the last hole in that posture -- mailbox SQUATTING at the source: before
// it, PutEnvelope was first-write-wins from anyone over an unauthenticated
// HPKE base mode, so a stranger could race the tenant and plant a
// mismatching envelope at every locator the tenant named. A Put is now
// accepted only with a signature by the finalized lease's `consumer` over
// the envelope's digest (internal/envelopesig: the chain's own
// MultiSignature semantics, reused from ADR-014's wallet login -- no new
// crypto), verified at the mailbox's own finalized head. First-write-wins
// from anyone became consumer-signed only. This package implements exactly
// the two operations the ADR names, with the ADR's bounds, and nothing
// else:
//
//   - PutEnvelope(lease_id, envelope): accepted only for a lease that
//     exists in finalized state, is not confirmed, is not terminal, and
//     has no envelope yet; bounded to 256 KiB (the ADR's bound); AND
//     carrying the lease `consumer`'s signature (the X-OpenInfra-Consumer-
//     Signature header: the runtime's MultiSignature shape -- scheme tag ++
//     64 bytes -- over sha256(domain || genesis || lease_id ||
//     sha256(envelope))). The consumer is read from the SAME finalized
//     Leases read acceptance already performs (bytes 32..64 of the value --
//     the layout the runtime's golden fixtures pin; see
//     lease_fixture_test.go); the check adds no new chain storage read.
//     The genesis hash is the chain's own (chain_getBlockHash(0), node
//     metadata like the finalized head every read already comes from), read
//     per Put like every other fact here -- an unverifiable lease or an
//     unknown genesis is a refused Put (fail closed, as ever).
//   - GetEnvelope(lease_id): returns the envelope (200), reports nothing
//     held (404), or reports the envelope deleted at confirmation/terminal
//     (410).
//
// The custodial path is unaffected by construction: a custodial lease's
// consumer is the bridge account and its delivery is the push path (ADR-045
// §4 -- the bridge never names mailboxes). If a custodial lease ever did use
// a mailbox, the rule is uniform -- the consumer (the bridge) signs; there
// is no special path here and none is needed.
//
// # The deletion mechanism, stated honestly
//
// ADR-045 §4: "A mailbox deletes the envelope when the lease is confirmed
// or reaches a terminal state." §6 is equally clear that this "cannot be
// proved, so the design does not rely on it" -- key rotation is the
// erasure mechanism. The mechanism implemented here is the honest one for
// a service with no authority over the chain: the mailbox READS the chain
// (finalized Leases + DeployConfirmations over JSON-RPC) and deletes on
// observation --
//
//   - lazily, on every Get (a confirmed/terminal lease's envelope is
//     deleted and answered with 410 before the envelope is served);
//   - and by a background sweep (SweepOnce on a ticker, cmd/mailbox's
//     default 30 s) over every held lease, so envelopes do not linger
//     while nobody asks.
//
// A chain-read failure NEVER blocks a Get's delivery (the envelope is
// ciphertext the Agent verifies anyway; serving it on a transient RPC
// failure costs nothing and withholding is the failure mode the design
// already tolerates) -- but it DOES block a Put's acceptance (validation
// is the gate: an unverifiable lease is a refused Put, fail closed).
//
// # What a mailbox is NOT
//
// Not a queue, not an RPC bus, not storage of anything but the envelope:
// in-memory by design (a restart loses held envelopes; the ADR's threat
// model covers withholding -- the tenant re-Puts while the lease is
// unconfirmed and unfilled, and the Agent's timeout covers the rest).
// Persistence would add a durability story the ADR does not ask for; the
// in-memory bound (max leases held, refuse beyond it) keeps the service's
// resource use bounded without one. Anyone may run one -- the tenant
// itself, a Portal, a stranger (cmd/mailbox is one binary with a few
// flags).
package mailbox

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/walletlogin"
)

// MaxEnvelopeBytes is ADR-045 §4's size bound on an envelope (256 KiB).
const MaxEnvelopeBytes = 256 * 1024

// MinEnvelopeBytes is the smallest well-formed envelope: the encapsulation
// (1120) + the AEAD tag (16). A shorter body is refused at Put (it can
// never open), never stored.
const MinEnvelopeBytes = 1136

// Lease states (pallet-lease's LeaseState discriminants). The mailbox
// accepts Puts for the live states and refuses the terminal ones; the
// deletion rule (confirmed OR terminal) uses the same table.
const (
	LeaseStateCreated   = 0
	LeaseStateActive    = 1
	LeaseStateCompleted = 2
	LeaseStateExpired   = 3
	LeaseStateDisputed  = 4
)

// LeaseEncodedLen is the finalized Leases value's fixed size (provider 32 +
// consumer 32 + resource_hash 32 + start 4 + end 4 + state 1 -- the layout
// the Rust agent-chain codec pins and registrar.go's finalizedLease reads).
const LeaseEncodedLen = 105

// The consumer's offset inside the finalized Leases value: bytes 32..64
// (after the provider's 32 bytes). ADR-045 Amendment 1's verifier reads the
// lease's `consumer` here -- the same read acceptance already performs, one
// wider decode. The offset (and LeaseEncodedLen itself) is pinned against
// the runtime's golden fixture (lease.bin) by lease_fixture_test.go: a
// future Lease layout change must fail that test, never silently
// mis-attribute the consumer.
const (
	leaseConsumerStart = 32
	leaseConsumerEnd   = 64
	// leaseEndStart..leaseEndEnd is the end block (u32 LE), after start.
	leaseEndStart = 100
	leaseEndEnd   = 104
)

// SignatureHeader is the PUT header carrying the consumer's signature
// (ADR-045 Amendment 1): the hex of the runtime's MultiSignature shape --
// one scheme tag byte (0 = Ed25519, 1 = Sr25519) ++ the 64-byte signature,
// envelopesig.SignatureLen bytes total. The mailbox is the only consumer of
// its own PUT shape (the ADR: the contract change is additive on the wire);
// the name lives in envelopesig (the shared signature contract -- the
// signing side and this verifying side cannot drift on it) and is
// re-exported here as the HTTP surface's own definition point.
const SignatureHeader = envelopesig.SignatureHeader

// Errors the Server maps to HTTP statuses. Every one is a refusal, named.
var (
	// ErrBadLeaseID reports a lease id that is not a decimal u64.
	ErrBadLeaseID = errors.New("mailbox: lease id is not a decimal u64")
	// ErrTooLarge reports an envelope above the ADR's 256 KiB bound.
	ErrTooLarge = errors.New("mailbox: envelope exceeds the 256 KiB bound (ADR-045 §4)")
	// ErrTooSmall reports an envelope below the smallest well-formed size.
	ErrTooSmall = errors.New("mailbox: envelope is below the smallest well-formed size (enc 1120 + tag 16)")
	// ErrUnknownLease reports a Put for a lease the finalized chain does not have.
	ErrUnknownLease = errors.New("mailbox: lease does not exist in finalized state")
	// ErrLeaseTerminal reports a Put for a lease that is Completed or Expired.
	ErrLeaseTerminal = errors.New("mailbox: lease is terminal (Completed or Expired)")
	// ErrLeaseConfirmed reports a Put for a lease with a deploy-confirmation marker.
	ErrLeaseConfirmed = errors.New("mailbox: lease is already deploy-confirmed")
	// ErrAlreadyHeld reports a second Put for a lease the mailbox already holds.
	ErrAlreadyHeld = errors.New("mailbox: an envelope is already held for this lease")
	// ErrStoreFull reports a Put beyond the held-lease bound.
	ErrStoreFull = errors.New("mailbox: the held-lease bound is reached")
	// ErrChainUnavailable reports a validation read that could not complete
	// (a Put is refused -- validation is the gate; a Get still serves, see
	// the package doc).
	ErrChainUnavailable = errors.New("mailbox: the chain validation read failed")
	// ErrMissingSignature reports a Put without the consumer's signature
	// header (ADR-045 Amendment 1: first-write-wins from anyone became
	// consumer-signed only).
	ErrMissingSignature = errors.New("mailbox: PutEnvelope requires the lease consumer's signature (the " + SignatureHeader + " header, ADR-045 Amendment 1)")
	// ErrBadSignature reports a signature header that is not the wire shape:
	// hex of exactly envelopesig.SignatureLen bytes (scheme tag ++ 64-byte
	// signature).
	ErrBadSignature = errors.New("mailbox: the consumer signature is malformed (hex of " +
		strconv.Itoa(envelopesig.SignatureLen) + " bytes: scheme tag ++ 64-byte signature, ADR-045 Amendment 1)")
	// ErrSchemeNotSupported reports a signature whose scheme tag is neither
	// Ed25519 (0) nor Sr25519 (1) -- the two schemes the runtime's
	// MultiSignature carries for AccountId32 and ADR-014's wallet login
	// accepts (ADR-048: no other scheme ever verifies here).
	ErrSchemeNotSupported = errors.New("mailbox: the signature's scheme tag is not Ed25519 (0) or Sr25519 (1)")
	// ErrSignatureInvalid reports a well-formed signature that does not
	// verify against the lease's consumer over the envelope's digest (a
	// non-consumer's signature, a signature over another lease/genesis, or
	// tampered envelope bytes -- every one a refusal).
	ErrSignatureInvalid = errors.New("mailbox: the signature does not verify against the lease's consumer (ADR-045 Amendment 1)")
)

// Store is the mailbox's in-memory envelope store: at most one envelope per
// lease, bounded by maxLeases leases.
type Store struct {
	mu        sync.Mutex
	envelopes map[uint64][]byte
	// signers is the key each held envelope was put under (ADR-045 Amendment 12).
	signers   map[uint64][32]byte
	maxLeases int
}

// NewStore builds a store bounded to maxLeases held leases.
func NewStore(maxLeases int) *Store {
	if maxLeases < 1 {
		maxLeases = 1
	}
	return &Store{envelopes: map[uint64][]byte{}, signers: map[uint64][32]byte{}, maxLeases: maxLeases}
}

// Put stores the envelope for leaseID. Refusals: a second envelope for a
// lease already held (ErrAlreadyHeld), the held-lease bound (ErrStoreFull).
// Size validation is the Server's (it owns the HTTP body limits).
func (s *Store) Put(leaseID uint64, envelope []byte) error {
	return s.PutFor(leaseID, envelope, [32]byte{})
}

// PutFor stores the envelope under the key that signed it (ADR-045 Amendment 12). A held envelope put under the same key
// is ErrAlreadyHeld. A held envelope put under another key, that the account has since replaced, is replaced whatever
// its order, so that the old key cannot block the new one; an envelope nobody replaces stays.
func (s *Store) PutFor(leaseID uint64, envelope []byte, signer [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, exists := s.signers[leaseID]; exists && held == signer {
		return ErrAlreadyHeld
	}
	if _, exists := s.envelopes[leaseID]; !exists && len(s.envelopes) >= s.maxLeases {
		return ErrStoreFull
	}
	stored := make([]byte, len(envelope))
	copy(stored, envelope)
	s.envelopes[leaseID] = stored
	s.signers[leaseID] = signer
	return nil
}

// Get returns the held envelope (a copy) and whether one is held.
func (s *Store) Get(leaseID uint64) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	envelope, ok := s.envelopes[leaseID]
	if !ok {
		return nil, false
	}
	stored := make([]byte, len(envelope))
	copy(stored, envelope)
	return stored, true
}

// Delete removes any held envelope for leaseID (idempotent).
func (s *Store) Delete(leaseID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.envelopes, leaseID)
	delete(s.signers, leaseID)
}

// LeaseIDs returns every held lease id, sorted (the sweep's walk order).
func (s *Store) LeaseIDs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.envelopes))
	for leaseID := range s.envelopes {
		ids = append(ids, leaseID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// Len is the number of held envelopes (diagnostics + tests).
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.envelopes)
}

// LeaseFacts is what the mailbox needs from a finalized Leases value: the
// state discriminant (acceptance refuses terminal leases; the deletion rule
// uses it) and the `consumer` (ADR-045 Amendment 1's signature verifier --
// bytes 32..64 of the value, the layout the runtime's golden fixtures pin).
type LeaseFacts struct {
	State    byte
	Consumer [32]byte
	// Provider is bytes 0..32: its present key signs the lease's peer records.
	Provider [32]byte
	// End is the lease's end block (bytes 100..104, u32 LE). ADR-069
	// Amendment 3 accepts a lease record only while the lease is before it.
	End uint32
}

// ChainValidator is the finalized-chain fact surface the mailbox validates
// against (the blockchainbridge RPCClient's shape, narrowed to what this
// package reads -- a test double stands in for the chain in unit tests).
// leaseOver reports whether the lease has ended for the stores that hold data for it: its state is
// Completed or Expired, or the finalized head has reached its end block. The second rule is LH41: a
// lease that never started stays Created on chain with its end behind it, so the state alone never
// ends it, and its held data would stay for ever. A lease with no end block (0) is judged by state only.
// endedAt is leaseOver for a caller that already holds the finalized head (the peer records' MeshHead).
func endedAt(facts LeaseFacts, finalized uint64) bool {
	if facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired {
		return true
	}
	return facts.End != 0 && finalized >= uint64(facts.End)
}

func leaseOver(ctx context.Context, chain ChainValidator, facts LeaseFacts) (bool, error) {
	if facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired {
		return true, nil
	}
	if facts.End == 0 {
		return false, nil
	}
	head, err := chain.FinalizedBlock(ctx)
	if err != nil {
		return false, err
	}
	return head >= uint64(facts.End), nil
}

type ChainValidator interface {
	// Lease returns the lease's facts and whether the lease exists at the
	// finalized head. The consumer comes from the SAME value read (no second
	// chain read: Amendment 1's check reuses acceptance's own read).
	Lease(ctx context.Context, leaseID uint64) (LeaseFacts, bool, error)
	// Confirmed reports whether DeployConfirmations[leaseID] carries a
	// non-zero confirmation block.
	Confirmed(ctx context.Context, leaseID uint64) (bool, error)
	// Genesis returns the chain's genesis block hash -- Amendment 1's
	// signed message's cross-chain-replay binding (the node's own metadata,
	// chain_getBlockHash(0), not a storage read).
	Genesis(ctx context.Context) ([32]byte, error)
	// FinalizedBlock returns the finalized head's block number. Orders are
	// stamped with it on receipt and dropped once an order could no longer be
	// live (see SnapshotOrderStore.Put).
	FinalizedBlock(ctx context.Context) (uint64, error)
	// LeaseSigner is Lease and the key in force for the lease's consumer
	// (ADR-045 Amendment 12), read at the SAME finalized head. The key is the
	// account itself while the account has never changed its key. A failed read
	// or a malformed entry is an error: never the account's key by default.
	LeaseSigner(ctx context.Context, leaseID uint64) (LeaseFacts, bool, [32]byte, error)
}

// keyInForceAt is the key that signs for account at head: Keys.CurrentKey[account] when the account has
// changed its key, the account itself when the entry is absent (ADR-045 Amendment 12). A read that fails, or an
// entry that is not 32 bytes, is an error, never a fallback.
func keyInForceAt(ctx context.Context, rpc *blockchainbridge.RPCClient, head string, account [32]byte) ([32]byte, error) {
	value, found, err := rpc.Storage(ctx, blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:]), head)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: Keys.CurrentKey read: %v", ErrChainUnavailable, err)
	}
	if !found {
		return account, nil
	}
	if len(value) != 32 {
		return [32]byte{}, fmt.Errorf("%w: Keys.CurrentKey is %d bytes, expected 32", ErrChainUnavailable, len(value))
	}
	var key [32]byte
	copy(key[:], value)
	return key, nil
}

// RPCValidator validates against a real chain over JSON-RPC (the same
// finalized-read pattern registrar.go uses: the finalized head's hash is
// the block argument of every read).
type RPCValidator struct {
	rpc *blockchainbridge.RPCClient
	// lookups holds and bounds what LeaseSigner reads.
	lookups leaseLookups
	// headsBounded makes AtHead take one lookup: set by NewRouteValidator, for the routes that read the head
	// for every request. The other validators leave it false, so their AtHead is unchanged.
	headsBounded bool
}

// NewRPCValidator builds the chain validator over the bridge's RPC client.
func NewRPCValidator(rpc *blockchainbridge.RPCClient) *RPCValidator {
	validator := &RPCValidator{rpc: rpc}
	validator.lookups.limit(DefaultLeaseLookupsPerSecond)
	return validator
}

// NewRouteValidator builds the chain validator of a route that reads the head for every request (the peer
// records and the snapshot returns). It has its own lookup bound, of perSecond, so those routes never use up
// the lookups of the envelopes and the secrets, and its AtHead takes one lookup from that bound.
func NewRouteValidator(rpc *blockchainbridge.RPCClient, perSecond int) (*RPCValidator, error) {
	validator := NewRPCValidator(rpc)
	if err := validator.SetLeaseLookupLimit(perSecond); err != nil {
		return nil, err
	}
	validator.headsBounded = true
	return validator, nil
}

// Lease reads pallet_lease::Leases[lease_id] at the finalized head and
// decodes the state (the value's last byte) and the consumer (bytes 32..64)
// from the one value -- the layout LeaseEncodedLen + the consumer offsets
// name, pinned against the runtime's golden fixtures by
// lease_fixture_test.go.
func (v *RPCValidator) Lease(ctx context.Context, leaseID uint64) (LeaseFacts, bool, error) {
	head, err := v.rpc.FinalizedHead(ctx)
	if err != nil {
		return LeaseFacts{}, false, fmt.Errorf("%w: finalized head: %v", ErrChainUnavailable, err)
	}
	return leaseAt(ctx, v.rpc, head, leaseID)
}

// LeaseSigner reads the lease and the key in force for its consumer at one finalized head (ADR-045 Amendment 12).
// The key starts from the lease's consumer, never from the request. The head's read starts after the call; the
// lease and its key are read once per head, and within the bound of leaselookups.go. A failed read is not kept.
func (v *RPCValidator) LeaseSigner(ctx context.Context, leaseID uint64) (LeaseFacts, bool, [32]byte, error) {
	head, err := v.lookups.head.get(ctx, v.rpc.FinalizedHead)
	if err != nil {
		return LeaseFacts{}, false, [32]byte{}, fmt.Errorf("%w: finalized head: %v", ErrChainUnavailable, err)
	}
	if held, ok := v.lookups.held(head, leaseID); ok {
		return held.facts, held.exists, held.key, nil
	}
	if !v.lookups.take(time.Now(), ctx.Value(knownSourceKey{}) != nil) {
		return LeaseFacts{}, false, [32]byte{}, ErrTooManyLookups
	}
	var read leaseSigner
	read.facts, read.exists, err = leaseAt(ctx, v.rpc, head, leaseID)
	if err != nil {
		return read.facts, read.exists, [32]byte{}, err
	}
	if read.exists {
		if read.key, err = keyInForceAt(ctx, v.rpc, head, read.facts.Consumer); err != nil {
			return read.facts, true, [32]byte{}, err
		}
	}
	v.lookups.keep(head, leaseID, read)
	return read.facts, read.exists, read.key, nil
}

func leaseAt(ctx context.Context, rpc *blockchainbridge.RPCClient, head string, leaseID uint64) (LeaseFacts, bool, error) {
	value, found, err := rpc.Storage(ctx, blockchainbridge.LeaseStorageKey(leaseID), head)
	if err != nil {
		return LeaseFacts{}, false, fmt.Errorf("%w: Leases read: %v", ErrChainUnavailable, err)
	}
	if !found {
		return LeaseFacts{}, false, nil
	}
	if len(value) != LeaseEncodedLen {
		return LeaseFacts{}, false, fmt.Errorf("%w: Leases[%d] is %d bytes, expected exactly %d",
			ErrChainUnavailable, leaseID, len(value), LeaseEncodedLen)
	}
	// provider 32 + consumer 32 + resource_hash 32 + start 4 + end 4 + state 1:
	// the consumer is the value's second field; the state its fixed tail.
	var facts LeaseFacts
	copy(facts.Provider[:], value[:leaseConsumerStart])
	copy(facts.Consumer[:], value[leaseConsumerStart:leaseConsumerEnd])
	facts.End = binary.LittleEndian.Uint32(value[leaseEndStart:leaseEndEnd])
	facts.State = value[LeaseEncodedLen-1]
	return facts, true, nil
}

// Confirmed reads pallet_scheduling::DeployConfirmations[lease_id]: absent
// or zero = unconfirmed (the ValueQuery default the pallet documents).
func (v *RPCValidator) Confirmed(ctx context.Context, leaseID uint64) (bool, error) {
	head, err := v.rpc.FinalizedHead(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: finalized head: %v", ErrChainUnavailable, err)
	}
	value, found, err := v.rpc.Storage(ctx, blockchainbridge.DeployConfirmationsStorageKey(leaseID), head)
	if err != nil {
		return false, fmt.Errorf("%w: DeployConfirmations read: %v", ErrChainUnavailable, err)
	}
	if !found || len(value) == 0 {
		return false, nil
	}
	if len(value) != 4 {
		return false, fmt.Errorf("%w: DeployConfirmations[%d] is %d bytes, expected exactly 4",
			ErrChainUnavailable, leaseID, len(value))
	}
	return binary.LittleEndian.Uint32(value) != 0, nil
}

// Genesis reads the chain's genesis block hash (chain_getBlockHash(0) -- the
// node's own metadata, not a storage read; the same read tenantclient's
// GenesisHash performs for the envelope info's chain binding). Amendment 1's
// signed message binds it, so a Put cannot be verified without it: a node
// that cannot answer is a refused Put (fail closed, like every other chain
// failure on the acceptance path).
// FinalizedBlock reads the finalized head's block number.
func (v *RPCValidator) FinalizedBlock(ctx context.Context) (uint64, error) {
	_, number, err := v.finalized(ctx)
	return number, err
}

// finalized is the finalized head's hash and number.
func (v *RPCValidator) finalized(ctx context.Context) (string, uint64, error) {
	hash, err := v.rpc.FinalizedHead(ctx)
	if err != nil {
		return "", 0, fmt.Errorf("%w: finalized head: %v", ErrChainUnavailable, err)
	}
	header, err := v.rpc.HeaderAt(ctx, hash)
	if err != nil {
		return "", 0, fmt.Errorf("%w: finalized header: %v", ErrChainUnavailable, err)
	}
	number, err := header.BlockNumber()
	if err != nil {
		return "", 0, fmt.Errorf("%w: %v", ErrChainUnavailable, err)
	}
	return hash, number, nil
}

func (v *RPCValidator) Genesis(ctx context.Context) ([32]byte, error) {
	var genesis [32]byte
	genesisHex, err := v.rpc.BlockHash(ctx, 0)
	if err != nil {
		return genesis, fmt.Errorf("%w: genesis block hash: %v", ErrChainUnavailable, err)
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(genesisHex, "0x"))
	if err != nil || len(decoded) != len(genesis) {
		return genesis, fmt.Errorf("%w: the genesis hash is not 32 bytes of hex", ErrChainUnavailable)
	}
	copy(genesis[:], decoded)
	return genesis, nil
}

// Logger is the minimal logging surface (slog.Logger satisfies it; tests
// inject a recorder).
type Logger interface {
	Warn(msg string, args ...any)
	Info(msg string, args ...any)
}

// Server is the mailbox's HTTP surface: the two ADR-045 §4 operations.
type Server struct {
	store *Store
	// layers holds the image-layers parts (ADR-077 Amendment 1), one per lease.
	// Nil unless ConfigureLayers was called.
	layers *LayersStore
	// logGrants holds the log-grant parts (ADR-068 Amendment 2), one per lease.
	// Nil unless ConfigureLogGrants was called.
	logGrants *LayersStore
	// ingress holds the declaration slots (ADR-069 Amendment 5, section 3a), up to four per
	// lease. Nil unless ConfigureIngress was called.
	ingress *IngressStore
	secrets *SecretUpdateStore
	// orders is nil unless EnableSnapshotOrders was called: with the route off the
	// snapshot order mailbox holds nothing and answers 404 like any unknown path.
	orders *SnapshotOrderStore
	// returns is nil unless EnableSnapshotReturns was called (ADR-057 Amendment 8): with the route
	// off the return path answers 404 and stores nothing.
	returns *snapshotReturnRoute
	// endpoints is nil unless EnableEndpointRecords was called (ADR-013 §2).
	endpoints *EndpointRecordStore
	// signerStatements is nil unless EnableSignerStatements was called (ADR-052 amendment 2).
	signerStatements *SignerStatementStore
	// storage is nil unless EnableStorageRecords was called (ADR-068 Amendment 3).
	storage *StorageRecordStore
	// leaseRecords and leaseMesh are nil unless EnableLeaseEndpointRecords was
	// called (ADR-069 Amendment 3).
	leaseRecords *LeaseEndpointStore
	leaseMesh    MeshValidator
	// peers and mesh are nil unless EnablePeerRecords was called (ADR-065 §3).
	peers *PeerRecordStore
	// refused bounds the false signatures a source can make the node read for.
	refused   badSignatures
	mesh      MeshValidator
	validator ChainValidator
	log       Logger
	// puts limits the PUTs of each source, unproven those without a valid signature (leaselookups.go),
	// maxHeld the bytes of all stores.
	puts     putLimit
	unproven putLimit
	known    knownSources
	budgetMu sync.Mutex
	maxHeld  int
}

// NewServer builds the mailbox server.
func NewServer(store *Store, validator ChainValidator, log Logger) *Server {
	return &Server{
		store:     store,
		secrets:   NewSecretUpdateStore(),
		validator: validator,
		log:       log,
		puts:      putLimit{max: DefaultPutsPerSourcePerMinute},
		unproven: putLimit{max: DefaultUnprovenPutsPerSourcePerMinute,
			sourcesPer48: unprovenSourcesPer48, sourcesPer32: unprovenSourcesPer32},
		maxHeld: DefaultMaxHeldBytes,
	}
}

// Handler returns the HTTP handler: PUT/GET /envelopes/{lease_id}. Any
// other path or method is refused (the surface is exactly the two
// operations).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(secretUpdatesPathBase, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			s.putSecretUpdate(w, r)
		case http.MethodGet:
			s.getSecretUpdate(w, r)
		default:
			w.Header().Set("Allow", "GET, PUT")
			writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET and PUT on secret updates only")
		}
	})
	if s.orders != nil {
		mux.HandleFunc(snapshotOrdersPathBase, s.snapshotOrdersHandler)
	}
	if s.returns != nil {
		mux.HandleFunc(snapshotReturnsPathBase, s.snapshotReturnsHandler)
	}
	if s.endpoints != nil {
		mux.HandleFunc(endpointRecordsPathBase, s.endpointRecordsHandler)
		if s.signerStatements != nil {
			mux.HandleFunc(signerStatementsPathBase, s.signerStatementsHandler)
		}
	}
	if s.storage != nil {
		mux.HandleFunc(storageRecordsPath, s.storageListHandler)
		mux.HandleFunc(storageRecordsPathBase, s.storageRecordHandler)
	}
	if s.leaseRecords != nil {
		mux.HandleFunc(leaseEndpointRecordsPathBase, s.leaseEndpointRecordsHandler)
	}
	if s.peers != nil {
		mux.HandleFunc(peerRecordsPathBase, s.peerRecords)
	}
	mux.HandleFunc("/envelopes/", func(w http.ResponseWriter, r *http.Request) {
		if leaseID, slot, ok := IngressPath(r.URL.Path); ok {
			if s.ingress == nil {
				http.NotFound(w, r)
				return
			}
			s.ingressRoute(w, r, leaseID, slot)
			return
		}
		if strings.HasSuffix(r.URL.Path, LayersPathSuffix) {
			if s.layers == nil {
				http.NotFound(w, r)
				return
			}
			s.layersRoute(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, LogGrantPathSuffix) {
			if s.logGrants == nil {
				http.NotFound(w, r)
				return
			}
			s.logGrantRoute(w, r)
			return
		}
		leaseID, err := leaseIDFromPath(r.URL.Path)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		switch r.Method {
		case http.MethodPut:
			s.putEnvelope(w, r, leaseID)
		case http.MethodGet:
			s.getEnvelope(w, r, leaseID)
		default:
			w.Header().Set("Allow", "GET, PUT")
			writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET and PUT only")
		}
	})
	return s.limitPuts(mux)
}

func leaseIDFromPath(path string) (uint64, error) {
	const prefix = "/envelopes/"
	if !strings.HasPrefix(path, prefix) {
		return 0, ErrBadLeaseID
	}
	remainder := strings.TrimPrefix(path, prefix)
	if remainder == "" || strings.Contains(remainder, "/") {
		return 0, ErrBadLeaseID
	}
	value, err := strconv.ParseUint(remainder, 10, 64)
	if err != nil {
		return 0, ErrBadLeaseID
	}
	return value, nil
}

// putEnvelope implements PutEnvelope's acceptance rules (ADR-045 §4 as
// amended by Amendment 1): the lease exists in finalized state, is not
// confirmed, is not terminal, has no envelope yet, the body is within the
// size bound -- AND the PUT carries the lease's `consumer`'s signature over
// the envelope's digest (the X-OpenInfra-Consumer-Signature header). A
// chain read that cannot complete refuses the Put (validation is the gate --
// fail closed); a Get is not blocked by the same failure (the package doc's
// deletion note). The signature is verified after the lease's state and the
// size bound, before the confirmation is read (a PUT without a valid one
// causes no further read), and BEFORE the store's own first-write-wins check --
// the "has no envelope yet" condition lives in Store.Put, which runs after
// the signature -- so a well-formed signature that does not verify is a
// named 403 even at a FULL mailbox, where a valid signature would get the
// 409. Deliberate, and safer than checking the store first: an unverified
// PUT gets the same 403 whether the mailbox is full or empty (no "mailbox
// full" oracle; nothing is stored either way), and only the consumer's own
// valid signature can see the 200/409 distinction.
func (s *Server) putEnvelope(w http.ResponseWriter, r *http.Request, leaseID uint64) {
	// The signature's wire shape is parsed first -- a PUT without it is
	// malformed whatever the lease says (the cheapest refusal, no chain
	// work; Amendment 1: consumer-signed only).
	signature, err := parseSignatureHeader(r.Header.Get(SignatureHeader))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body, err := readBoundedBody(r, MaxEnvelopeBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if len(body) < MinEnvelopeBytes {
		writeError(w, http.StatusBadRequest, ErrTooSmall.Error())
		return
	}
	ctx, proven, ok := s.provePut(w, r, leaseID)
	if !ok {
		return
	}
	facts, exists, signer, err := s.validator.LeaseSigner(ctx, leaseID)
	if err != nil {
		s.log.Warn("PutEnvelope validation failed (chain unavailable); refusing",
			"lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, ErrUnknownLease.Error())
		return
	}
	if facts.State == LeaseStateCompleted || facts.State == LeaseStateExpired {
		writeError(w, http.StatusConflict, ErrLeaseTerminal.Error())
		return
	}
	// Amendment 1's condition: the signature must verify against the lease's
	// consumer over sha256(domain
	// || genesis || lease_id || sha256(envelope)) -- the consumer from the
	// SAME Leases read above (no new chain storage read), the genesis from
	// the node's own metadata. Fail closed: an unverifiable lease or an
	// unreachable genesis is a refused Put.
	genesis, err := s.validator.Genesis(r.Context())
	if err != nil {
		s.log.Warn("PutEnvelope validation failed (genesis unavailable); refusing",
			"lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if !envelopesig.Verify(genesis, leaseID, body, signer, signature) {
		s.log.Warn("PutEnvelope refused: the signature does not verify against the lease's consumer",
			"lease_id", leaseID)
		writeError(w, http.StatusForbidden, ErrSignatureInvalid.Error())
		return
	}
	proven()
	confirmed, err := s.validator.Confirmed(r.Context(), leaseID)
	if err != nil {
		s.log.Warn("PutEnvelope validation failed (chain unavailable); refusing",
			"lease_id", leaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, ErrChainUnavailable.Error())
		return
	}
	if confirmed {
		writeError(w, http.StatusConflict, ErrLeaseConfirmed.Error())
		return
	}
	if err := s.admit(len(body), func() error { return s.store.PutFor(leaseID, body, signer) }); err != nil {
		status := http.StatusConflict
		if errors.Is(err, ErrStoreFull) || errors.Is(err, ErrByteBudget) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	s.log.Info("PutEnvelope accepted",
		"lease_id", leaseID, "bytes", len(body),
		"lease_state", facts.State, "held", s.store.Len())
	w.WriteHeader(http.StatusOK)
}

// parseSignatureHeader decodes the X-OpenInfra-Consumer-Signature header:
// hex of exactly envelopesig.SignatureLen bytes (the runtime's
// MultiSignature shape -- scheme tag ++ 64-byte signature). The scheme tag
// is checked here (a named 400 for an unsupported scheme, ADR-048's
// Ed25519/Sr25519-only posture); the cryptographic verification is
// envelopesig.Verify's.
func parseSignatureHeader(header string) ([]byte, error) {
	if header == "" {
		return nil, ErrMissingSignature
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(header, "0x"))
	if err != nil || len(decoded) != envelopesig.SignatureLen {
		return nil, ErrBadSignature
	}
	switch walletlogin.Scheme(decoded[0]) {
	case walletlogin.SchemeEd25519, walletlogin.SchemeSr25519:
		return decoded, nil
	default:
		return nil, ErrSchemeNotSupported
	}
}

// getEnvelope implements GetEnvelope: the held envelope (200), nothing held
// (404), or deleted-at-confirmation/terminal (410). The lazy deletion check
// runs before serving: a confirmed or terminal lease's envelope is deleted
// and answered 410 (ADR-045 §4). A chain-read failure here serves the
// envelope anyway -- the deletion is best-effort by design (ADR-045 §6:
// "this cannot be proved, so the design does not rely on it"), and the
// envelope is ciphertext the Agent verifies regardless.
func (s *Server) getEnvelope(w http.ResponseWriter, r *http.Request, leaseID uint64) {
	envelope, held := s.store.Get(leaseID)
	if !held {
		writeError(w, http.StatusNotFound, "mailbox holds no envelope for this lease")
		return
	}
	deleted, err := s.deleteIfDone(r.Context(), s.validator, leaseID)
	if err != nil {
		s.log.Warn("GetEnvelope deletion check failed (chain unavailable); serving the envelope anyway",
			"lease_id", leaseID, "err", err)
	} else if deleted {
		s.log.Info("GetEnvelope: lease confirmed or terminal; envelope deleted",
			"lease_id", leaseID)
		writeError(w, http.StatusGone, "the lease is confirmed or terminal; the envelope was deleted (ADR-045 §4)")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(envelope)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(envelope)
}

// deleteIfDone deletes the held envelope for leaseID when the finalized
// chain says the lease is confirmed or terminal (or gone -- an abandoned
// lease has nothing to hold for); returns whether it deleted.
func (s *Server) deleteIfDone(ctx context.Context, chain ChainValidator, leaseID uint64) (bool, error) {
	facts, exists, err := chain.Lease(ctx, leaseID)
	if err != nil {
		return false, err
	}
	over := !exists
	if exists {
		if over, err = leaseOver(ctx, chain, facts); err != nil {
			return false, err
		}
	}
	if over {
		s.store.Delete(leaseID)
		return true, nil
	}
	confirmed, err := chain.Confirmed(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if confirmed {
		s.store.Delete(leaseID)
		return true, nil
	}
	return false, nil
}

// SweepOnce is one background reaper pass: every held lease is checked
// against the finalized chain and deleted when confirmed or terminal (the
// ADR's deletion rule, applied without waiting for a Get). Chain-read
// failures are logged and skipped (the next sweep retries). Returns the
// number deleted.
func (s *Server) SweepOnce(ctx context.Context) int {
	chain := newSweepReads(s.validator)
	deleted := s.sweepSnapshotOrders(ctx, chain)
	deleted += s.sweepPeerRecords(ctx, chain)
	deleted += s.sweepSnapshotReturns(ctx, chain)
	deleted += s.sweepLayers(ctx, chain)
	deleted += s.sweepIngress(ctx, chain)
	deleted += s.sweepSecretUpdates(ctx, chain)
	for _, leaseID := range s.store.LeaseIDs() {
		didDelete, err := s.deleteIfDone(ctx, chain, leaseID)
		if err != nil {
			s.log.Warn("sweep: deletion check failed; retrying on the next sweep",
				"lease_id", leaseID, "err", err)
			continue
		}
		if didDelete {
			deleted++
		}
	}
	return deleted
}

// RunSweeper runs SweepOnce on the given interval until ctx is done (the
// background half of the deletion mechanism).
func (s *Server) RunSweeper(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if deleted := s.SweepOnce(ctx); deleted > 0 {
				s.log.Info("sweep deleted held entries",
					"deleted", deleted, "held_envelopes", s.store.Len())
			}
		}
	}
}

// readBoundedBody reads at most limit+1 bytes (the +1 detects the overflow
// without buffering it) and refuses anything above limit.
func readBoundedBody(r *http.Request, limit int) ([]byte, error) {
	limited := &io.LimitedReader{R: r.Body, N: int64(limit) + 1}
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("mailbox: body read: %w", err)
	}
	if len(body) > limit {
		return nil, ErrTooLarge
	}
	return body, nil
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintln(w, message)
}
