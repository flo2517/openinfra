// Peer records (ADR-065 §3, Amendment 2): what one meshed lease's provider sends
// another's. A record is sealed to the recipient, so the mailbox reads no
// address in it. It keeps the latest one per sender and recipient while the
// record is valid and the sender still signs with the same key, and takes one
// only from the provider of a lease in the same network. The HTTP contract is in
// protocol/proto/openinfra/mesh/v1/mesh.proto.

package mailbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	meshv1 "github.com/openinfra/network/protocol/generated/go/mesh/v1"
)

const (
	// MaxPeerRecordBytes bounds one record.
	MaxPeerRecordBytes = 8 * 1024
	// A network has 15 peers for a lease; the rest is room for members that
	// left. Past it the record put longest ago goes.
	maxSendersPerRecipient = 32
	// What all records may take together, far above what running networks need.
	maxPeerStoreBytes = 64 << 20
	// How far from the finalized head a fetch's block may be, either way.
	peerFetchWindowBlocks = 100
	// The furthest deadline taken: a record lives 1,200 blocks, and the
	// sender's finalized head may be 20 blocks ahead of this one.
	maxPeerValidityBlocks = 1220

	peerRecordSignatureDomain = "openinfra-peer-record-sig-v1\x00"
	peerRecordFetchDomain     = "openinfra-peer-record-get-v1\x00"
)

// ErrStaleRecord reports a record that does not come after the one held.
var ErrStaleRecord = errors.New("mailbox: a record at least as new is already held")

// peerRecordSignedMessage is what the sender lease's provider signs. It does
// not depend on how protobuf encodes the record.
func peerRecordSignedMessage(genesis [32]byte, record *meshv1.PeerRecord) []byte {
	message := []byte(peerRecordSignatureDomain)
	message = append(message, genesis[:]...)
	message = append(message, record.Consumer...)
	message = append(message, record.NetworkTag...)
	message = binary.LittleEndian.AppendUint64(message, record.SenderLeaseId)
	message = binary.LittleEndian.AppendUint64(message, record.RecipientLeaseId)
	message = append(message, record.WgPublicKey...)
	message = append(message, record.RecipientWgPublicKey...)
	message = binary.LittleEndian.AppendUint64(message, record.Sequence)
	message = binary.LittleEndian.AppendUint64(message, record.DeadlineBlock)
	digest := sha256.Sum256(record.Sealed)
	return append(message, digest[:]...)
}

// peerRecordFetchMessage is what the recipient lease's provider signs to read.
func peerRecordFetchMessage(genesis [32]byte, recipientLeaseID, block uint64) []byte {
	message := []byte(peerRecordFetchDomain)
	message = append(message, genesis[:]...)
	message = binary.LittleEndian.AppendUint64(message, recipientLeaseID)
	return binary.LittleEndian.AppendUint64(message, block)
}

func verifyProvider(key [32]byte, message, signature []byte) bool {
	return len(signature) == ed25519.SignatureSize && ed25519.Verify(key[:], message, signature)
}

// Membership is what the mailbox needs of a finalized Mesh.Memberships value.
type Membership struct {
	Consumer   [32]byte
	NetworkTag [32]byte
	// WgPublicKey is nil until the lease's provider publishes it.
	WgPublicKey []byte
}

// MeshValidator is the chain surface peer records need besides ChainValidator.
type MeshValidator interface {
	// AtHead fixes the finalized head, so that one request reads one state.
	AtHead(ctx context.Context) (MeshHead, error)
}

// MeshHead is the chain at one finalized block.
type MeshHead interface {
	FinalizedBlock() uint64
	Lease(ctx context.Context, leaseID uint64) (LeaseFacts, bool, error)
	Membership(ctx context.Context, leaseID uint64) (Membership, bool, error)
	// PresentKey is the key that signs for the account now (ADR-049
	// Amendment 6): Keys.CurrentKey, or the account itself.
	PresentKey(ctx context.Context, account [32]byte) ([32]byte, error)
}

// decodeMembership reads consumer 32 ++ network_tag 32 ++ slot u8 ++
// Option<[u8; 32]> ++ deposit u64.
func decodeMembership(value []byte) (Membership, error) {
	const fixed = 32 + 32 + 1
	const deposit = 8
	var membership Membership
	switch {
	case len(value) == fixed+1+deposit && value[fixed] == 0:
	case len(value) == fixed+33+deposit && value[fixed] == 1:
		membership.WgPublicKey = bytes.Clone(value[fixed+1 : fixed+33])
	default:
		return Membership{}, fmt.Errorf("a membership of %d bytes is not the expected layout", len(value))
	}
	copy(membership.Consumer[:], value[:32])
	copy(membership.NetworkTag[:], value[32:64])
	return membership, nil
}

type rpcHead struct {
	rpc    *blockchainbridge.RPCClient
	hash   string
	number uint64
}

// AtHead reads the finalized head once; what follows is read at that block. On a route validator
// (NewRouteValidator) the read takes one lookup from the route's bound, and is refused when none is left.
func (v *RPCValidator) AtHead(ctx context.Context) (MeshHead, error) {
	if v.headsBounded && !v.lookups.take(time.Now(), ctx.Value(knownSourceKey{}) != nil) {
		return nil, ErrTooManyLookups
	}
	hash, number, err := v.finalized(ctx)
	if err != nil {
		return nil, err
	}
	return &rpcHead{v.rpc, hash, number}, nil
}

func (h *rpcHead) FinalizedBlock() uint64 { return h.number }

func (h *rpcHead) Lease(ctx context.Context, leaseID uint64) (LeaseFacts, bool, error) {
	return leaseAt(ctx, h.rpc, h.hash, leaseID)
}

func (h *rpcHead) storage(ctx context.Context, key string) ([]byte, bool, error) {
	value, found, err := h.rpc.Storage(ctx, key, h.hash)
	if err != nil {
		return nil, false, fmt.Errorf("%w: storage read: %v", ErrChainUnavailable, err)
	}
	return value, found, nil
}

// Membership reads Mesh.Memberships[lease_id]. A chain without the pallet
// holds nothing there, so every record is refused.
func (h *rpcHead) Membership(ctx context.Context, leaseID uint64) (Membership, bool, error) {
	value, found, err := h.storage(ctx, blockchainbridge.MeshMembershipStorageKey(leaseID))
	if err != nil || !found {
		return Membership{}, false, err
	}
	membership, err := decodeMembership(value)
	if err != nil {
		return Membership{}, false, fmt.Errorf("%w: %v", ErrChainUnavailable, err)
	}
	return membership, true, nil
}

// PresentKey reads Keys.CurrentKey[account].
func (h *rpcHead) PresentKey(ctx context.Context, account [32]byte) ([32]byte, error) {
	value, found, err := h.storage(ctx, blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:]))
	if err != nil || !found {
		return account, err
	}
	if len(value) != ed25519.PublicKeySize {
		return account, fmt.Errorf("%w: Keys.CurrentKey is %d bytes", ErrChainUnavailable, len(value))
	}
	return [32]byte(value), nil
}

type heldPeerRecord struct {
	sequence uint64
	deadline uint64
	// provider is the sender lease's provider account; signer the key that
	// signed, its present key at the time.
	provider, signer [32]byte
	bytes            []byte
	put              uint64
}

// PeerRecordStore keeps the latest record of each sender for each recipient.
type PeerRecordStore struct {
	mu            sync.Mutex
	records       map[uint64]map[uint64]heldPeerRecord
	maxRecipients int
	puts          uint64
	// size is the bytes held, never above maxBytes.
	size, maxBytes int
}

// NewPeerRecordStore bounds the recipients held for.
func NewPeerRecordStore(maxRecipients int) *PeerRecordStore {
	return &PeerRecordStore{records: map[uint64]map[uint64]heldPeerRecord{}, maxRecipients: max(maxRecipients, 1), maxBytes: maxPeerStoreBytes}
}

// put keeps the record if it comes after the one held from this sender. The
// same record again is accepted. A held record that expired, or was signed by
// another key, sets no floor: a key that was replaced cannot block the new one.
func (s *PeerRecordStore) put(recipient, sender, finalized uint64, record heldPeerRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	senders, ok := s.records[recipient]
	if !ok {
		if len(s.records) >= s.maxRecipients || s.size+len(record.bytes) > s.maxBytes {
			return ErrStoreFull
		}
		senders = map[uint64]heldPeerRecord{}
		s.records[recipient] = senders
	}
	held, known := senders[sender]
	if known && held.signer == record.signer && held.deadline > finalized &&
		(record.sequence < held.sequence ||
			record.sequence == held.sequence && !bytes.Equal(record.bytes, held.bytes)) {
		return ErrStaleRecord
	}
	replaced, full := held, !known && len(senders) >= maxSendersPerRecipient
	oldest := sender
	if full {
		first := true
		for id, other := range senders {
			if first || other.put < senders[oldest].put {
				oldest, first = id, false
			}
		}
		replaced = senders[oldest]
	}
	size := s.size - len(replaced.bytes) + len(record.bytes)
	if size > s.maxBytes {
		return ErrStoreFull
	}
	if full {
		delete(senders, oldest)
	}
	s.size = size
	s.puts++
	record.put = s.puts
	record.bytes = bytes.Clone(record.bytes)
	senders[sender] = record
	return nil
}

type senderRecord struct {
	sender uint64
	heldPeerRecord
}

// list returns the records held for a recipient, by sender.
func (s *PeerRecordStore) list(recipient uint64) []senderRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := make([]senderRecord, 0, len(s.records[recipient]))
	for sender, held := range s.records[recipient] {
		records = append(records, senderRecord{sender, held})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].sender < records[j].sender })
	return records
}

// drop removes a listed record, unless a later put replaced it.
func (s *PeerRecordStore) drop(recipient uint64, record senderRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	senders := s.records[recipient]
	held, ok := senders[record.sender]
	if !ok || held.put != record.put {
		return
	}
	s.size -= len(held.bytes)
	delete(senders, record.sender)
	if len(senders) == 0 {
		delete(s.records, recipient)
	}
}

// forget drops everything held for a recipient.
func (s *PeerRecordStore) forget(recipient uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, held := range s.records[recipient] {
		s.size -= len(held.bytes)
	}
	delete(s.records, recipient)
}

func (s *PeerRecordStore) recipients() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.records))
	for id := range s.records {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}
