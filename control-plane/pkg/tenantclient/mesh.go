package tenantclient

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The tenant's side of the mesh (ADR-065 §1): a network is (the tenant's
// account, a 32-byte tag), and it exists as long as a lease is in it. Joining
// and leaving are pallet-mesh extrinsics signed by the lease's consumer.
const (
	MeshPalletIndex         = 22
	JoinNetworkCallIndex    = 0
	LeaveNetworkCallIndex   = 1
	meshNetworkKeyInfo      = "openinfra-mesh-network-key-v1\x00"
	maxMeshNetworkSlots     = 16
	maxMeshNetworkNameBytes = 64
)

// DeriveMeshNetworkTag returns the on-chain tag of the network the tenant
// calls name: HMAC-SHA256(key, name), with key = HKDF-SHA256 (RFC 5869, the
// seed's one derivation scheme: see DeriveSpecSalt) of the 32-byte wallet
// seed, empty salt, info meshNetworkKeyInfo. Nobody without the seed can
// confirm a guessed name from the chain, or rebuild the tag.
func DeriveMeshNetworkTag(seed []byte, name string) ([32]byte, error) {
	var tag [32]byte
	if len(seed) != 32 {
		return tag, errors.New("tenantclient: the network tag is derived from a 32-byte seed")
	}
	if name == "" || len(name) > maxMeshNetworkNameBytes {
		return tag, fmt.Errorf("tenantclient: a network name is 1 to %d bytes", maxMeshNetworkNameBytes)
	}
	key := hkdfExpand(hkdfExtract(nil, seed), []byte(meshNetworkKeyInfo), sha256.Size)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(name))
	copy(tag[:], mac.Sum(nil))
	return tag, nil
}

// MeshNetworkTag is DeriveMeshNetworkTag under this client's wallet.
func (c *Client) MeshNetworkTag(name string) ([32]byte, error) {
	return DeriveMeshNetworkTag(c.privateKey.Seed(), name)
}

// EncodeJoinNetworkCall encodes join_network(lease_id, network_tag).
func EncodeJoinNetworkCall(leaseID uint64, tag [32]byte) []byte {
	call := []byte{MeshPalletIndex, JoinNetworkCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	return append(call, tag[:]...)
}

// EncodeLeaveNetworkCall encodes leave_network(lease_id).
func EncodeLeaveNetworkCall(leaseID uint64) []byte {
	return binary.LittleEndian.AppendUint64([]byte{MeshPalletIndex, LeaveNetworkCallIndex}, leaseID)
}

// MeshMembership is pallet_mesh::Memberships[lease_id].
type MeshMembership struct {
	Consumer     [32]byte
	NetworkTag   [32]byte
	Slot         uint8
	KeyPublished bool
}

// consumer 32 ++ network_tag 32 ++ slot u8 ++ Option<[u8; 32]> ++ deposit u64.
func decodeMeshMembership(value []byte) (MeshMembership, error) {
	const beforeKey, deposit = 32 + 32 + 1, 8
	var membership MeshMembership
	switch {
	case len(value) == beforeKey+1+deposit && value[beforeKey] == 0:
	case len(value) == beforeKey+1+32+deposit && value[beforeKey] == 1:
		membership.KeyPublished = true
	default:
		return membership, fmt.Errorf("tenantclient: a mesh membership of %d bytes is not the expected layout", len(value))
	}
	copy(membership.Consumer[:], value[:32])
	copy(membership.NetworkTag[:], value[32:64])
	membership.Slot = value[64]
	return membership, nil
}

// BoundedVec<Option<u64>, 16>: the index is the slot.
func decodeMeshSlots(value []byte) ([]*uint64, error) {
	bad := errors.New("tenantclient: a mesh network is not the expected layout")
	// At most 16 entries, so the compact length is one byte.
	if len(value) == 0 || value[0]&3 != 0 || int(value[0]>>2) > maxMeshNetworkSlots {
		return nil, bad
	}
	slots := make([]*uint64, value[0]>>2)
	rest := value[1:]
	for i := range slots {
		switch {
		case len(rest) >= 1 && rest[0] == 0:
			rest = rest[1:]
		case len(rest) >= 9 && rest[0] == 1:
			lease := binary.LittleEndian.Uint64(rest[1:9])
			slots[i], rest = &lease, rest[9:]
		default:
			return nil, bad
		}
	}
	if len(rest) != 0 {
		return nil, bad
	}
	return slots, nil
}

func (c *Client) finalizedStorage(ctx context.Context, key string) ([]byte, bool, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return nil, false, err
	}
	return c.rpc.Storage(ctx, key, head)
}

// MeshMembership reads a lease's membership at the finalized head.
func (c *Client) MeshMembership(ctx context.Context, leaseID uint64) (MeshMembership, bool, error) {
	value, found, err := c.finalizedStorage(ctx, blockchainbridge.MeshMembershipStorageKey(leaseID))
	if err != nil || !found {
		return MeshMembership{}, false, err
	}
	membership, err := decodeMeshMembership(value)
	return membership, err == nil, err
}

// MeshSlots reads a network's slots at the finalized head; empty for one
// that does not exist.
func (c *Client) MeshSlots(ctx context.Context, consumer, tag [32]byte) ([]*uint64, error) {
	value, found, err := c.finalizedStorage(ctx, blockchainbridge.MeshNetworkStorageKey(consumer, tag))
	if err != nil || !found {
		return nil, err
	}
	return decodeMeshSlots(value)
}

// JoinNetwork puts the lease in the network and waits until finalized state
// shows it. A lease already there is a success. The checks before submitting
// only name the refusals the chain would make, which a submission does not.
func (c *Client) JoinNetwork(ctx context.Context, leaseID uint64, tag [32]byte, wait time.Duration) (MeshMembership, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return MeshMembership{}, err
	}
	current, member, err := c.MeshMembership(ctx, leaseID)
	if err != nil {
		return MeshMembership{}, err
	}
	if member {
		if current.Consumer == c.Account() && current.NetworkTag == tag {
			return current, nil
		}
		return MeshMembership{}, fmt.Errorf("lease %d is already in another network: remove it first", leaseID)
	}
	lease, found, err := c.Lease(ctx, leaseID)
	if err != nil {
		return MeshMembership{}, err
	}
	switch {
	case !found:
		return MeshMembership{}, fmt.Errorf("lease %d does not exist on the finalized head", leaseID)
	case lease.Consumer != c.Account():
		return MeshMembership{}, ErrConsumerMismatch
	}
	if _, located, err := c.finalizedStorage(ctx, blockchainbridge.DeliveryLocatorsStorageKey(leaseID)); err != nil {
		return MeshMembership{}, err
	} else if !located {
		return MeshMembership{}, fmt.Errorf("lease %d names no delivery mailbox, so its peers could not reach it", leaseID)
	}
	if _, err := c.SubmitCall(ctx, EncodeJoinNetworkCall(leaseID, tag)); err != nil {
		return MeshMembership{}, fmt.Errorf("submit join_network: %w", err)
	}
	var joined MeshMembership
	err = waitFinalized(ctx, wait, func() (bool, error) {
		membership, member, err := c.MeshMembership(ctx, leaseID)
		joined = membership
		return member && membership.NetworkTag == tag, err
	})
	if err != nil {
		return MeshMembership{}, fmt.Errorf("lease %d did not join: %w (is it still running, the network under 16 members, and the deposit affordable?)", leaseID, err)
	}
	return joined, nil
}

// LeaveNetwork takes the lease out of its network and waits until finalized
// state shows it. A lease in none is a success.
func (c *Client) LeaveNetwork(ctx context.Context, leaseID uint64, wait time.Duration) error {
	if err := c.EnsureVersion(ctx); err != nil {
		return err
	}
	current, member, err := c.MeshMembership(ctx, leaseID)
	if err != nil || !member {
		return err
	}
	if current.Consumer != c.Account() {
		return ErrConsumerMismatch
	}
	if _, err := c.SubmitCall(ctx, EncodeLeaveNetworkCall(leaseID)); err != nil {
		return fmt.Errorf("submit leave_network: %w", err)
	}
	return waitFinalized(ctx, wait, func() (bool, error) {
		_, member, err := c.MeshMembership(ctx, leaseID)
		return !member, err
	})
}

// waitFinalized polls finalized state every second until done, or `wait`
// (120 s if zero) has passed.
func waitFinalized(ctx context.Context, wait time.Duration, done func() (bool, error)) error {
	if wait <= 0 {
		wait = 120 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		ok, err := done()
		if err != nil || ok {
			return err
		}
		if time.Now().After(deadline) {
			return ErrTimedOut
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
