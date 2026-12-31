package tenantclient

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/openinfra/network/internal/blockchainbridge"
	"golang.org/x/crypto/blake2b"
)

// pallet-queue-registry (ADR-073), in the runtime from spec 38 at index 24. The
// call indexes are the #[pallet::call_index] values in
// blockchain/pallets/queue-registry/src/lib.rs. These encoders are hand-written:
// tenant-codegen does not cover this pallet yet.
const (
	QueueRegistryPalletIndex       = 24
	QueueRegisterCallIndex         = 0
	QueueUpdateCommitmentCallIndex = 1
	QueueRetireCallIndex           = 2
	QueueRemoveCallIndex           = 3
)

// EncodeQueueRegisterCall encodes register(queue_id_hash, commitment): pallet
// index, call index, then the two 32-byte arguments, unprefixed (fixed-size
// arrays have no length prefix in SCALE).
func EncodeQueueRegisterCall(queueIDHash, commitment [32]byte) []byte {
	call := make([]byte, 0, 2+32+32)
	call = append(call, QueueRegistryPalletIndex, QueueRegisterCallIndex)
	call = append(call, queueIDHash[:]...)
	return append(call, commitment[:]...)
}

// RegisterQueue signs and submits register(queueIDHash, commitment) as the
// tenant's account and returns the extrinsic hash. It does not wait for
// finality: the caller checks the Queues entry on the finalized head.
func (c *Client) RegisterQueue(ctx context.Context, queueIDHash, commitment [32]byte) (string, error) {
	return c.submitQueueCall(ctx, EncodeQueueRegisterCall(queueIDHash, commitment), "register queue")
}

// EncodeQueueUpdateCommitmentCall encodes update_commitment(queue_id_hash, commitment): pallet index, call
// index, then the two 32-byte arguments, unprefixed.
func EncodeQueueUpdateCommitmentCall(queueIDHash, commitment [32]byte) []byte {
	call := make([]byte, 0, 2+32+32)
	call = append(call, QueueRegistryPalletIndex, QueueUpdateCommitmentCallIndex)
	call = append(call, queueIDHash[:]...)
	return append(call, commitment[:]...)
}

// UpdateQueueCommitment signs and submits update_commitment as the owner, which replaces the queue's
// commitment and bumps its version (ADR-073). It returns the extrinsic hash and does not wait for finality:
// the caller checks the Queues entry on the finalized head.
func (c *Client) UpdateQueueCommitment(ctx context.Context, queueIDHash, commitment [32]byte) (string, error) {
	return c.submitQueueCall(ctx, EncodeQueueUpdateCommitmentCall(queueIDHash, commitment), "update the queue commitment")
}

// EncodeQueueRetireCall encodes retire(queue_id_hash).
func EncodeQueueRetireCall(queueIDHash [32]byte) []byte {
	return append([]byte{QueueRegistryPalletIndex, QueueRetireCallIndex}, queueIDHash[:]...)
}

// RetireQueue signs and submits retire as the owner. The queue takes nothing any more, for good.
func (c *Client) RetireQueue(ctx context.Context, queueIDHash [32]byte) (string, error) {
	return c.submitQueueCall(ctx, EncodeQueueRetireCall(queueIDHash), "retire the queue")
}

// EncodeQueueRemoveCall encodes remove(queue_id_hash).
func EncodeQueueRemoveCall(queueIDHash [32]byte) []byte {
	return append([]byte{QueueRegistryPalletIndex, QueueRemoveCallIndex}, queueIDHash[:]...)
}

// RemoveQueue signs and submits remove as the owner of a retired queue: the record goes, and what was held for it
// comes back (ADR-073 Amendment 4).
func (c *Client) RemoveQueue(ctx context.Context, queueIDHash [32]byte) (string, error) {
	return c.submitQueueCall(ctx, EncodeQueueRemoveCall(queueIDHash), "remove the queue")
}

// QueueDeposit is what the chain holds for a new queue, from its own constants.
func (c *Client) QueueDeposit(ctx context.Context) (uint64, error) {
	deposit, err := c.rpc.IntegerConstant(ctx, "QueueRegistry", "QueueDeposit")
	if err != nil {
		return 0, fmt.Errorf("read the deposit of a queue: %w", err)
	}
	return deposit, nil
}

// QueueDepositHeld is what the finalized chain holds for this account's queue: zero for one registered before there
// were deposits.
func (c *Client) QueueDepositHeld(ctx context.Context, queueIDHash [32]byte) (uint64, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	account := c.Account()
	key := blockchainbridge.DoubleMapStorageKey("QueueRegistry", "QueueDeposits", account[:], queueIDHash[:])
	value, found, err := c.rpc.Storage(ctx, key, head)
	if err != nil {
		return 0, fmt.Errorf("read the queue's deposit: %w", err)
	}
	if !found {
		return 0, nil
	}
	if len(value) != 8 {
		return 0, fmt.Errorf("the queue's deposit is %d bytes, want 8", len(value))
	}
	return binary.LittleEndian.Uint64(value), nil
}

// submitQueueCall signs a pallet-queue-registry call as this account and submits it.
func (c *Client) submitQueueCall(ctx context.Context, call []byte, what string) (string, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return "", err
	}
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return "", err
	}
	genesis, err := c.signingGenesis(ctx)
	if err != nil {
		return "", err
	}
	nonce, err := c.AccountNonce(ctx)
	if err != nil {
		return "", err
	}
	hash, err := c.SignAndSubmit(ctx, call, nonce, version, genesis)
	if err != nil {
		return "", fmt.Errorf("submit %s: %w", what, err)
	}
	return hash, nil
}

// Domain labels for the queue registry hashes (ADR-073 Amendment 1, Proposed).
// Blake2b-256 of label || fields. Every variable-length field is preceded by
// its length as a u32 little-endian; the fixed 32-byte fields are not.
const (
	QueueIDDomain         = "openinfra/queue-id/v1"
	QueueRawIDDomain      = "openinfra/queue-raw-id/v1"
	QueueCommitmentDomain = "openinfra/queue-commitment/v1"
)

// appendLenPrefixed appends the u32 little-endian length of b, then b.
func appendLenPrefixed(out, b []byte) []byte {
	out = binary.LittleEndian.AppendUint32(out, uint32(len(b)))
	return append(out, b...)
}

// QueueIDFromNonce is the queue id: blake2b-256("openinfra/queue-raw-id/v1" ||
// owner_account || nonce), 32 bytes. The owner is in the preimage, so two owners
// cannot make the same id, and a node that checks the id against the bundle's
// owner and nonce cannot be handed an id that another owner's bundle claims.
func QueueIDFromNonce(owner [32]byte, nonce [32]byte) [32]byte {
	buf := []byte(QueueRawIDDomain)
	buf = append(buf, owner[:]...)
	buf = append(buf, nonce[:]...)
	return blake2b.Sum256(buf)
}

// QueueIDHash is queue_id_hash = blake2b-256("openinfra/queue-id/v1" ||
// owner_account || len(queue_id) || queue_id). The owner is part of the
// preimage, so the same name under two owners gives two registry entries.
func QueueIDHash(owner [32]byte, queueID []byte) [32]byte {
	buf := []byte(QueueIDDomain)
	buf = append(buf, owner[:]...)
	buf = appendLenPrefixed(buf, queueID)
	return blake2b.Sum256(buf)
}

// QueueCommitment is commitment = blake2b-256("openinfra/queue-commitment/v1"
// || len(queue_id) || queue_id || owner_account || replica_set_commitment ||
// policy_hash). ADR-060 §5 names the fields; the two 32-byte inputs are fixed
// by the amendment, not invented here.
func QueueCommitment(queueID []byte, owner, replicaSet, policy [32]byte) [32]byte {
	buf := []byte(QueueCommitmentDomain)
	buf = appendLenPrefixed(buf, queueID)
	buf = append(buf, owner[:]...)
	buf = append(buf, replicaSet[:]...)
	buf = append(buf, policy[:]...)
	return blake2b.Sum256(buf)
}
