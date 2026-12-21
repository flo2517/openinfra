package tenantclient

import (
	"context"
	"fmt"
)

// pallet-queue-registry (ADR-073): the runtime index is fixed at 24 for the
// coming runtime PR (coordinator, 2026-12-21). The call indexes are the
// #[pallet::call_index] values in blockchain/pallets/queue-registry/src/lib.rs.
// These encoders are hand-written: tenant-codegen reads the runtime metadata,
// and the pallet is not in the runtime yet, so it cannot emit them. Add
// "QueueRegistry" to its PALLETS list when the pallet is wired in.
const (
	QueueRegistryPalletIndex       = 24
	QueueRegisterCallIndex         = 0
	QueueUpdateCommitmentCallIndex = 1
	QueueRetireCallIndex           = 2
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
// The runtime refuses it until the pallet is wired in.
func (c *Client) RegisterQueue(ctx context.Context, queueIDHash, commitment [32]byte) (string, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return "", err
	}
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return "", err
	}
	genesis, err := c.GenesisHash(ctx)
	if err != nil {
		return "", err
	}
	nonce, err := c.AccountNonce(ctx)
	if err != nil {
		return "", err
	}
	hash, err := c.SignAndSubmit(ctx, EncodeQueueRegisterCall(queueIDHash, commitment), nonce, version, genesis)
	if err != nil {
		return "", fmt.Errorf("submit register queue: %w", err)
	}
	return hash, nil
}
