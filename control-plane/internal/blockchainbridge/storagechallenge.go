package blockchainbridge

// Reads and calls of the storage possession challenge (ADR-080).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
)

const setServiceAddressCallIndex = 11

// pallet-storage's runtime index and its remove_day call.
const (
	bucketStoragePalletIndex = 23
	removeDayCallIndex       = 10
)

// maxServiceAddress is pallet-network-validator's MAX_SERVICE_ADDRESS.
const maxServiceAddress = 128

// StorageCommitment is one tenant's terms in force on a node in a window.
type StorageCommitment struct {
	Tenant    [32]byte
	RootHash  [32]byte
	LeafCount uint64
}

type storageTerms struct {
	root       [32]byte
	leaves     uint64
	fromWindow uint64
}

// StorageCommitmentsAt reads the terms in force in window on node, ordered by
// tenant, from the state at head. It is exact for the current window of head
// and, as the pallet keeps one previous pair of terms, for that one only.
func (c *RPCClient) StorageCommitmentsAt(ctx context.Context, head string, node [32]byte, window uint64) ([]StorageCommitment, error) {
	prefix := append(Twox128([]byte("BucketStorage")), Twox128([]byte("Commitments"))...)
	prefix = append(prefix, blake2128Concat(node[:])...)
	keys, err := c.KeysWithPrefix(ctx, "0x"+hex.EncodeToString(prefix), head)
	if err != nil {
		return nil, err
	}
	var out []StorageCommitment
	for _, key := range keys {
		// blake2_128(tenant), then the tenant.
		if len(key) != len(prefix)+16+32 {
			return nil, errors.New("blockchainbridge: a commitment key of an unexpected length")
		}
		tenant := [32]byte(key[len(key)-32:])
		value, found, err := c.Storage(ctx, "0x"+hex.EncodeToString(key), head)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		terms, ok, err := termsInForce(value, window)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, StorageCommitment{Tenant: tenant, RootHash: terms.root, LeafCount: terms.leaves})
		}
	}
	slices.SortFunc(out, func(a, b StorageCommitment) int { return bytes.Compare(a.Tenant[:], b.Tenant[:]) })
	return out, nil
}

// termsInForce decodes the start of a pallet-storage Commitment (current,
// previous, ending) and applies its rule: the newest terms whose first window
// is not after window, unless the end is not after it either.
func termsInForce(value []byte, window uint64) (storageTerms, bool, error) {
	short := errors.New("blockchainbridge: a commitment record is too short")
	readTerms := func() (storageTerms, error) {
		if len(value) < 8+32+8+8 {
			return storageTerms{}, short
		}
		t := storageTerms{
			root:       [32]byte(value[8:40]),
			leaves:     binary.LittleEndian.Uint64(value[40:48]),
			fromWindow: binary.LittleEndian.Uint64(value[48:56]),
		}
		value = value[56:]
		return t, nil
	}
	option := func() (bool, error) {
		if len(value) < 1 || value[0] > 1 {
			return false, short
		}
		set := value[0] == 1
		value = value[1:]
		return set, nil
	}
	current, err := readTerms()
	if err != nil {
		return storageTerms{}, false, err
	}
	var previous *storageTerms
	if set, err := option(); err != nil {
		return storageTerms{}, false, err
	} else if set {
		t, err := readTerms()
		if err != nil {
			return storageTerms{}, false, err
		}
		previous = &t
	}
	if set, err := option(); err != nil {
		return storageTerms{}, false, err
	} else if set {
		if len(value) < 8 {
			return storageTerms{}, false, short
		}
		if binary.LittleEndian.Uint64(value) <= window {
			return storageTerms{}, false, nil
		}
	}
	switch {
	case current.fromWindow <= window:
		return current, true, nil
	case previous != nil && previous.fromWindow <= window:
		return *previous, true, nil
	}
	return storageTerms{}, false, nil
}

// CurrentKeyAt is the key an account signs with at head: the account itself
// until it rotates (ADR-049 Amendment 6).
func (c *RPCClient) CurrentKeyAt(ctx context.Context, head string, account [32]byte) ([32]byte, error) {
	value, found, err := c.Storage(ctx, currentKeyStorageKey(account), head)
	if err != nil {
		return account, err
	}
	if !found {
		return account, nil
	}
	if len(value) != 32 {
		return account, fmt.Errorf("Keys.CurrentKey is %d bytes, want 32", len(value))
	}
	return [32]byte(value), nil
}

// ServiceAddressAt is where a validator says storage nodes reach it, if it
// recorded an address.
func (c *RPCClient) ServiceAddressAt(ctx context.Context, head string, validator [32]byte) (string, bool, error) {
	value, found, err := c.Storage(ctx, MapStorageKey("NetworkValidator", "ServiceAddresses", validator[:]), head)
	if err != nil || !found {
		return "", false, err
	}
	// A compact length below 2^6 is one byte, below 2^14 two.
	var length, at int
	switch {
	case len(value) >= 1 && value[0]&3 == 0:
		length, at = int(value[0]>>2), 1
	case len(value) >= 2 && value[0]&3 == 1:
		length, at = int(binary.LittleEndian.Uint16(value)>>2), 2
	default:
		return "", false, errors.New("blockchainbridge: a service address with an unexpected encoding")
	}
	if length > maxServiceAddress || len(value) != at+length {
		return "", false, errors.New("blockchainbridge: a service address of an unexpected length")
	}
	return string(value[at:]), true, nil
}

// StorageDay names one node's record of one day of challenges.
type StorageDay struct {
	Node [32]byte
	Day  uint64
}

// StorageDaysPageAt returns one page of the day records pallet-storage keeps at
// head, starting after the page that gave after, or at the first one if after
// is empty. next is empty after the last page. There is one record per node and
// day, so they are read a page at a time.
func (c *RPCClient) StorageDaysPageAt(ctx context.Context, head, after string) (days []StorageDay, next string, err error) {
	prefix := append(Twox128([]byte("BucketStorage")), Twox128([]byte("Days"))...)
	keys, next, err := c.keysPage(ctx, "0x"+hex.EncodeToString(prefix), after, head)
	if err != nil {
		return nil, "", err
	}
	days = make([]StorageDay, 0, len(keys))
	for _, key := range keys {
		// blake2_128(node), the node, twox64(day), the day.
		if len(key) != len(prefix)+16+32+8+8 {
			return nil, "", errors.New("blockchainbridge: a day key of an unexpected length")
		}
		days = append(days, StorageDay{
			Node: [32]byte(key[len(prefix)+16:]),
			Day:  binary.LittleEndian.Uint64(key[len(key)-8:]),
		})
	}
	return days, next, nil
}

// RemoveStorageDay removes a day record past its retention. Anyone may.
func (r *Registrar) RemoveStorageDay(ctx context.Context, record StorageDay) error {
	call := append([]byte{bucketStoragePalletIndex, removeDayCallIndex}, record.Node[:]...)
	return r.SubmitDirectPending(ctx, binary.LittleEndian.AppendUint64(call, record.Day))
}

// SetServiceAddress records where storage nodes reach this validator. What is
// written stays readable: it must be a public service, never a person's
// address.
func (r *Registrar) SetServiceAddress(ctx context.Context, address string) error {
	if address == "" || len(address) > maxServiceAddress {
		return fmt.Errorf("a service address is 1 to %d bytes", maxServiceAddress)
	}
	call := []byte{networkValidatorPalletIndex, setServiceAddressCallIndex}
	call = append(call, CompactUint(uint64(len(address)))...)
	return r.SubmitDirectPending(ctx, append(call, address...))
}

// SigningKey is the key this Registrar signs with, for the signatures of the
// storage challenge. It is the account's current key after a rotation.
func (r *Registrar) SigningKey() ed25519.PrivateKey { return r.privateKey }
