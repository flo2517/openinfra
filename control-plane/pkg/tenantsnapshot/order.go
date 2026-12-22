package tenantsnapshot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
)

// Snapshot order client (ADR-057 Amendment 4). The tenant seals one order per
// (lease, sequence) to the provider's encryption key and PUTs it to the
// mailbox. The Rust reader in provider-agent/crates/agent-snapshot decodes
// the same bytes; sdk/vectors/snapshot-order-layout.json pins both sides.

const (
	// OrderContext is the composite signing context of an order; the only one (SO8).
	OrderContext = "openinfra-snapshot-order-v2"
	orderDomain  = "openinfra-snapshot-order-v2\x00"
	dekWrapInfo  = "openinfra-snapshot-dek-wrap-v1\x00"
	mailboxInfo  = "openinfra-snapshot-order-mailbox-v1\x00"

	// MaxOrderLifetimeBlocks caps what the client signs: 12 hours at 3 s blocks.
	MaxOrderLifetimeBlocks uint64 = 12 * 3600 / 3

	maxDEKWrapper = 4096
	maxTenantKey  = 2048
	maxSignature  = 4096
)

// Order is the decoded form of the wire layout the mailbox envelope seals.
type Order struct {
	ChainGenesis    [32]byte
	ProviderID      [32]byte
	LeaseID         uint64
	VolumeID        [32]byte
	SnapshotID      [32]byte
	Sequence        uint64
	Consistency     byte
	ExpiresAtBlock  uint64
	DEKWrapper      []byte
	TenantPublicKey []byte
	Signature       []byte
}

// Encode returns the wire layout: fixed fields in order, then each variable
// field as a u32 little-endian length and its bytes.
func (o *Order) Encode() []byte {
	var out bytes.Buffer
	out.Write(o.ChainGenesis[:])
	out.Write(o.ProviderID[:])
	writeU64(&out, o.LeaseID)
	out.Write(o.VolumeID[:])
	out.Write(o.SnapshotID[:])
	writeU64(&out, o.Sequence)
	out.WriteByte(o.Consistency)
	writeU64(&out, o.ExpiresAtBlock)
	for _, field := range [][]byte{o.DEKWrapper, o.TenantPublicKey, o.Signature} {
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(field)))
		out.Write(length[:])
		out.Write(field)
	}
	return out.Bytes()
}

// SignedMessage is the byte string the tenant's composite key signs under OrderContext:
// the domain, the fixed fields, and SHA-256 of the DEK wrapper.
func (o *Order) SignedMessage() []byte {
	wrapper := sha256.Sum256(o.DEKWrapper)
	var out bytes.Buffer
	out.WriteString(orderDomain)
	out.Write(o.ChainGenesis[:])
	out.Write(o.ProviderID[:])
	writeU64(&out, o.LeaseID)
	out.Write(o.VolumeID[:])
	out.Write(o.SnapshotID[:])
	writeU64(&out, o.Sequence)
	out.WriteByte(o.Consistency)
	writeU64(&out, o.ExpiresAtBlock)
	out.Write(wrapper[:])
	return out.Bytes()
}

// DEKWrapInfo is the HPKE info that binds the DEK wrapper to one chain, lease, volume and snapshot.
func DEKWrapInfo(genesis [32]byte, leaseID uint64, volumeID, snapshotID [32]byte) []byte {
	var out bytes.Buffer
	out.WriteString(dekWrapInfo)
	out.Write(genesis[:])
	writeU64(&out, leaseID)
	out.Write(volumeID[:])
	out.Write(snapshotID[:])
	return out.Bytes()
}

// MailboxInfo is the HPKE info of one sealed order envelope: the chain, the lease and the sequence.
func MailboxInfo(genesis [32]byte, leaseID, sequence uint64) []byte {
	var out bytes.Buffer
	out.WriteString(mailboxInfo)
	out.Write(genesis[:])
	writeU64(&out, leaseID)
	writeU64(&out, sequence)
	return out.Bytes()
}

// OrderPlan is what the tenant chooses for one snapshot pass.
type OrderPlan struct {
	ChainGenesis   [32]byte
	ProviderID     [32]byte
	LeaseID        uint64
	VolumeID       [32]byte
	SnapshotID     [32]byte
	Sequence       uint64
	Consistency    uint8
	ExpiresAtBlock uint64
	DEK            [32]byte
	// ProviderEncKey is the provider's hybrid encryption public key, read from the chain.
	ProviderEncKey []byte
	// HasPrevious and PreviousSequence are the last sequence this tenant signed for the
	// lease, kept by the tenant. A sequence carries one order forever, so the next one is
	// PreviousSequence+1 (or 1 when the tenant has signed none for the lease).
	HasPrevious      bool
	PreviousSequence uint64
}

// nextSequence is the one sequence a tenant may sign next for the lease.
func nextSequence(plan OrderPlan) uint64 {
	if !plan.HasPrevious {
		return 1
	}
	return plan.PreviousSequence + 1
}

// PinnedFacts is what the client read at one finalized block. Everything the
// refusals depend on comes from this one read.
type PinnedFacts struct {
	Head        uint64
	LeaseActive bool
	LeaseEnd    uint64
	Provider    [32]byte
}

var (
	ErrLeaseNotActive  = errors.New("snapshot order: the lease is not Active")
	ErrLeaseEnded      = errors.New("snapshot order: the lease has ended at the pinned finalized head")
	ErrNotAssignedHere = errors.New("snapshot order: the lease is assigned to another provider")
	ErrExpiryNotFuture = errors.New("snapshot order: the expiry is not after the pinned finalized head")
	ErrExpiryTooFar    = errors.New("snapshot order: the expiry is more than the allowed lifetime past the pinned finalized head")
	ErrConsistency     = errors.New("snapshot order: only the crash-consistent mode is supported")
	ErrSequenceNotNext = errors.New("snapshot order: the sequence is not the one after the last signed for this lease")
	ErrFieldTooLarge   = errors.New("snapshot order: a signed field is over its cap")
)

// SealOrder checks the plan against the pinned facts, signs the order with the
// tenant's composite key, and seals it to the provider. Nothing is sent. A
// refused plan produces no bytes at all.
func SealOrder(plan OrderPlan, facts PinnedFacts, tenant *compositesig.PrivateKey) (sealed []byte, order Order, err error) {
	switch {
	case !facts.LeaseActive:
		return nil, Order{}, ErrLeaseNotActive
	case facts.Head >= facts.LeaseEnd:
		return nil, Order{}, ErrLeaseEnded
	case facts.Provider != plan.ProviderID:
		return nil, Order{}, ErrNotAssignedHere
	case plan.ExpiresAtBlock <= facts.Head:
		return nil, Order{}, ErrExpiryNotFuture
	case plan.Consistency != ConsistencyCrash:
		return nil, Order{}, ErrConsistency
	case plan.Sequence != nextSequence(plan):
		return nil, Order{}, ErrSequenceNotNext
	case plan.ExpiresAtBlock-facts.Head > MaxOrderLifetimeBlocks:
		return nil, Order{}, ErrExpiryTooFar
	}
	recipient, err := hybridkem.NewPublicKey(plan.ProviderEncKey)
	if err != nil {
		return nil, Order{}, fmt.Errorf("snapshot order: provider encryption key: %w", err)
	}
	wrapper, err := hybridkem.Seal(recipient, DEKWrapInfo(plan.ChainGenesis, plan.LeaseID, plan.VolumeID, plan.SnapshotID), plan.DEK[:])
	if err != nil {
		return nil, Order{}, fmt.Errorf("snapshot order: wrap DEK: %w", err)
	}
	order = Order{
		ChainGenesis:    plan.ChainGenesis,
		ProviderID:      plan.ProviderID,
		LeaseID:         plan.LeaseID,
		VolumeID:        plan.VolumeID,
		SnapshotID:      plan.SnapshotID,
		Sequence:        plan.Sequence,
		Consistency:     plan.Consistency,
		ExpiresAtBlock:  plan.ExpiresAtBlock,
		DEKWrapper:      wrapper,
		TenantPublicKey: tenant.PublicKey(),
	}
	if len(order.DEKWrapper) > maxDEKWrapper || len(order.TenantPublicKey) > maxTenantKey {
		return nil, Order{}, ErrFieldTooLarge
	}
	order.Signature, err = tenant.Sign(OrderContext, order.SignedMessage())
	if err != nil {
		return nil, Order{}, fmt.Errorf("snapshot order: sign: %w", err)
	}
	if len(order.Signature) > maxSignature {
		return nil, Order{}, ErrFieldTooLarge
	}
	sealed, err = hybridkem.Seal(recipient, MailboxInfo(plan.ChainGenesis, plan.LeaseID, plan.Sequence), order.Encode())
	if err != nil {
		return nil, Order{}, fmt.Errorf("snapshot order: seal: %w", err)
	}
	return sealed, order, nil
}

// PutDigest is the digest the consumer signs for one mailbox PUT. It must
// match internal/mailbox.SnapshotOrderPutDigest byte for byte.
func PutDigest(genesis [32]byte, leaseID, sequence uint64, sealed []byte) [32]byte {
	body := sha256.Sum256(sealed)
	var out bytes.Buffer
	out.WriteString("openinfra-snapshot-order-put-v1\x00")
	out.Write(genesis[:])
	writeU64(&out, leaseID)
	writeU64(&out, sequence)
	out.Write(body[:])
	return sha256.Sum256(out.Bytes())
}

// PutOrder sends a sealed order to the mailbox. A 200 covers a new entry and an
// identical resend. Any other status is an error, and the caller may retry
// with the same bytes.
func PutOrder(ctx context.Context, client *http.Client, mailboxURL string, genesis [32]byte, leaseID, sequence uint64, sealed []byte, consumer ed25519.PrivateKey) error {
	digest := PutDigest(genesis, leaseID, sequence, sealed)
	sig := ed25519.Sign(consumer, digest[:])
	url := strings.TrimRight(mailboxURL, "/") + "/snapshot-orders/" +
		strconv.FormatUint(leaseID, 10) + "/" + strconv.FormatUint(sequence, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(sealed))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-OpenInfra-Consumer-Signature", hex.EncodeToString(sig))
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("snapshot order PUT: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
}

func writeU64(out *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	out.Write(b[:])
}
