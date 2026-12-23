package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// pallet-storage (ADR-074): the pointer to a bucket's sealed manifest.
const (
	// StoragePalletIndex is pallet-storage's runtime pallet index.
	StoragePalletIndex = 23
	// SetManifestCallIndex and RemoveBucketCallIndex are its calls.
	SetManifestCallIndex  = 0
	RemoveBucketCallIndex = 1
	// MaxManifestHolders is the pallet's MAX_HOLDERS.
	MaxManifestHolders = 3

	storagePalletName = "BucketStorage"
	bucketsItemName   = "Buckets"
)

// ErrBucketSequence reports that another publication took the sequence.
var ErrBucketSequence = errors.New("tenantclient: another publication of this bucket was recorded first")

// BucketPointer is pallet-storage's record of a bucket's current manifest.
type BucketPointer struct {
	Sequence   uint64
	ManifestID [16]byte
	BlobID     [32]byte
	Holders    [][32]byte
}

// EncodeSetManifestCall encodes set_manifest(bucket_id, sequence,
// manifest_id, blob_id, holders).
func EncodeSetManifestCall(bucketID [32]byte, pointer BucketPointer) ([]byte, error) {
	if len(pointer.Holders) > MaxManifestHolders {
		return nil, fmt.Errorf("tenantclient: a manifest pointer names at most %d holders", MaxManifestHolders)
	}
	call := []byte{StoragePalletIndex, SetManifestCallIndex}
	call = append(call, bucketID[:]...)
	call = binary.LittleEndian.AppendUint64(call, pointer.Sequence)
	call = append(call, pointer.ManifestID[:]...)
	call = append(call, pointer.BlobID[:]...)
	call = append(call, blockchainbridge.CompactUint(uint64(len(pointer.Holders)))...)
	for _, holder := range pointer.Holders {
		call = append(call, holder[:]...)
	}
	return call, nil
}

// EncodeRemoveBucketCall encodes remove_bucket(bucket_id).
func EncodeRemoveBucketCall(bucketID [32]byte) []byte {
	return append([]byte{StoragePalletIndex, RemoveBucketCallIndex}, bucketID[:]...)
}

// decodeBucketPointer reads the stored record: sequence u64, manifest_id,
// blob_id, holders, updated_at u32, deposit u64.
func decodeBucketPointer(value []byte) (BucketPointer, error) {
	var pointer BucketPointer
	const fixed = 8 + 16 + 32
	const trailer = 4 + 8
	bad := fmt.Errorf("tenantclient: a bucket record of %d bytes does not decode", len(value))
	if len(value) < fixed+1+trailer {
		return pointer, bad
	}
	pointer.Sequence = binary.LittleEndian.Uint64(value)
	copy(pointer.ManifestID[:], value[8:])
	copy(pointer.BlobID[:], value[24:])
	// A count of at most MaxManifestHolders is one compact byte.
	rest := value[fixed:]
	count := int(rest[0] >> 2)
	if rest[0]&0b11 != 0 || count > MaxManifestHolders || len(rest) != 1+32*count+trailer {
		return pointer, bad
	}
	for i := range count {
		var holder [32]byte
		copy(holder[:], rest[1+32*i:])
		pointer.Holders = append(pointer.Holders, holder)
	}
	return pointer, nil
}

func bucketKeyPrefix(account [32]byte) string {
	return blockchainbridge.MapStorageKey(storagePalletName, bucketsItemName, account[:])
}

func bucketKey(account, bucketID [32]byte) string {
	digest, _ := blake2b.New(16, nil) // a fixed, valid size
	_, _ = digest.Write(bucketID[:])
	return fmt.Sprintf("%s%x%x", bucketKeyPrefix(account), digest.Sum(nil), bucketID)
}

// BucketPointer reads an account's record of a bucket at the finalized head.
func (c *Client) BucketPointer(ctx context.Context, account, bucketID [32]byte) (BucketPointer, bool, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return BucketPointer{}, false, err
	}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return BucketPointer{}, false, err
	}
	value, found, err := c.rpc.Storage(ctx, bucketKey(account, bucketID), head)
	if err != nil || !found {
		return BucketPointer{}, false, err
	}
	pointer, err := decodeBucketPointer(value)
	return pointer, err == nil, err
}

// BucketPointers reads every bucket record of an account at one finalized
// head.
func (c *Client) BucketPointers(ctx context.Context, account [32]byte) (map[[32]byte]BucketPointer, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return nil, err
	}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := c.rpc.KeysWithPrefix(ctx, bucketKeyPrefix(account), head)
	if err != nil {
		return nil, err
	}
	pointers := make(map[[32]byte]BucketPointer, len(keys))
	for _, key := range keys {
		if len(key) < 32 {
			return nil, errors.New("tenantclient: a bucket key is too short")
		}
		var bucketID [32]byte
		copy(bucketID[:], key[len(key)-32:])
		value, found, err := c.rpc.Storage(ctx, fmt.Sprintf("0x%x", key), head)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		if pointers[bucketID], err = decodeBucketPointer(value); err != nil {
			return nil, err
		}
	}
	return pointers, nil
}

// SetManifest signs and submits a publication for this account and waits for
// the finalized record to show it.
func (c *Client) SetManifest(ctx context.Context, bucketID [32]byte, pointer BucketPointer, wait time.Duration) error {
	call, err := EncodeSetManifestCall(bucketID, pointer)
	if err != nil {
		return err
	}
	return c.submitAndWait(ctx, call, wait, func(ctx context.Context) (bool, error) {
		current, found, err := c.BucketPointer(ctx, c.account, bucketID)
		if err != nil || !found || current.Sequence < pointer.Sequence {
			return false, err
		}
		if current.Sequence != pointer.Sequence || !bytes.Equal(current.ManifestID[:], pointer.ManifestID[:]) {
			return false, ErrBucketSequence
		}
		return true, nil
	})
}

// RemoveBucket signs and submits the removal of this account's record of a
// bucket and waits for it to be gone from the finalized head.
func (c *Client) RemoveBucket(ctx context.Context, bucketID [32]byte, wait time.Duration) error {
	return c.submitAndWait(ctx, EncodeRemoveBucketCall(bucketID), wait, func(ctx context.Context) (bool, error) {
		_, found, err := c.BucketPointer(ctx, c.account, bucketID)
		return !found && err == nil, err
	})
}

// submitAndWait submits call and polls done: the finalized chain is the
// evidence, never the relay's acknowledgement.
func (c *Client) submitAndWait(ctx context.Context, call []byte, wait time.Duration,
	done func(context.Context) (bool, error)) error {
	if err := c.EnsureVersion(ctx); err != nil {
		return err
	}
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	genesis, err := c.signingGenesis(ctx)
	if err != nil {
		return err
	}
	nonce, err := c.AccountNonce(ctx)
	if err != nil {
		return err
	}
	if _, err := c.SignAndSubmit(ctx, call, nonce, version, genesis); err != nil {
		return fmt.Errorf("submit: %w", err)
	}
	if wait <= 0 {
		wait = 120 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		reached, err := done(ctx)
		if err != nil || reached {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("tenantclient: the chain did not show the change in time; " +
				"check that the account can pay the fee and the deposit, and that the holders are registered providers")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
