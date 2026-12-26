package tenantclient

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// The epoch record of a managed database (ADR-076, ADR-075 Amendment 2, ADR-076 Amendment 1). The
// customer signs `create` before the spec is delivered, and `remove` when the database is over.
// The record is keyed by (signer account, resource id), so only the customer's key writes it.
const (
	// EpochPalletIndex is pallet-epoch's index in the runtime (ADR-076: reserved at 25).
	EpochPalletIndex = 25
	// EpochCreateCallIndex is `create(resource, writer, group_hash)`, call 0 (holds the deposit).
	EpochCreateCallIndex = 0
	// EpochRemoveCallIndex is `remove(resource)`, call 2 (releases the deposit).
	EpochRemoveCallIndex = 2
	// EpochStorageItem is the double map Epochs[(owner, resource)].
	EpochStorageItem = "Epochs"
	// EpochPalletName is the pallet's name in the runtime metadata, which the storage keys hash.
	EpochPalletName = "Epoch"
	// DatabaseEngine and DatabaseEngineVersion are the managed database's engine, in the group hash.
	DatabaseEngine        = "postgresql"
	DatabaseEngineVersion = 18
	// DatabaseGroupDomain is the domain string of the group hash.
	DatabaseGroupDomain = "openinfra/managed-database/group/v1"
	// epochRecordLen is the stored layout: epoch u32, writer 32 bytes, group hash 32 bytes, deposit u64.
	epochRecordLen = 4 + 32 + 32 + 8
)

var (
	// ErrEpochRecordMismatch: a record exists for this resource, and it is not the one this order needs.
	// The command changes nothing; it prints what is stored.
	ErrEpochRecordMismatch = errors.New("tenantclient: the database's epoch record already exists with another writer or group")
	// ErrEpochRecordPending: the record was submitted but did not finalize in time. The lease is reserved,
	// nothing is running, and no usage is billed. Running the same command again continues.
	ErrEpochRecordPending = errors.New("tenantclient: the database's epoch record has not finalized yet")
	// ErrEpochRecordNotRemovable: the record belongs to a lease that is not over.
	ErrEpochRecordNotRemovable = errors.New("tenantclient: the database's record cannot be removed while its lease is not over")
)

// EpochRecord is a stored record: the epoch, its single writer, the group hash and the deposit held.
type EpochRecord struct {
	Epoch     uint32
	Writer    [32]byte
	GroupHash [32]byte
	Deposit   uint64
}

// DatabaseGroupHash is the group definition hash that the epoch record names (ADR-075 Amendment 2 defines the group id): blake2b-256 over the domain, the chain's
// genesis hash, the group id, the engine (u32 length, bytes), the engine version (u32), the server key pin
// (32 bytes), and the members (u32 count, then each account, the writer first). A managed database today has one
// member: its writer. Image, sizes and limits stay out, so they can change without a new writer.
func DatabaseGroupHash(genesis, groupID, serverKey, writer [32]byte) [32]byte {
	h, _ := blake2b.New256(nil)
	h.Write([]byte(DatabaseGroupDomain))
	h.Write(genesis[:])
	h.Write(groupID[:])
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(DatabaseEngine)))
	h.Write(u32[:])
	h.Write([]byte(DatabaseEngine))
	binary.LittleEndian.PutUint32(u32[:], DatabaseEngineVersion)
	h.Write(u32[:])
	h.Write(serverKey[:])
	binary.LittleEndian.PutUint32(u32[:], 1)
	h.Write(u32[:])
	h.Write(writer[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// EncodeEpochCreateCall is `pallet_epoch::create(resource, writer, group_hash)`.
func EncodeEpochCreateCall(resource, writer, groupHash [32]byte) []byte {
	call := make([]byte, 0, 2+32+32+32)
	call = append(call, EpochPalletIndex, EpochCreateCallIndex)
	call = append(call, resource[:]...)
	call = append(call, writer[:]...)
	call = append(call, groupHash[:]...)
	return call
}

// EncodeEpochRemoveCall is `pallet_epoch::remove(resource)`.
func EncodeEpochRemoveCall(resource [32]byte) []byte {
	call := make([]byte, 0, 2+32)
	call = append(call, EpochPalletIndex, EpochRemoveCallIndex)
	call = append(call, resource[:]...)
	return call
}

// epochChain is what the record steps need from the chain: a finalized read and a signed submission.
type epochChain interface {
	FinalizedHead(ctx context.Context) (string, error)
	Storage(ctx context.Context, key, head string) ([]byte, bool, error)
	SubmitCall(ctx context.Context, call []byte) error
}

// ReadEpochRecord reads Epochs[(owner, resource)] at the finalized head.
func ReadEpochRecord(ctx context.Context, ch epochChain, owner, resource [32]byte) (EpochRecord, bool, error) {
	head, err := ch.FinalizedHead(ctx)
	if err != nil {
		return EpochRecord{}, false, err
	}
	value, found, err := ch.Storage(ctx,
		blockchainbridge.DoubleMapStorageKey(EpochPalletName, EpochStorageItem, owner[:], resource[:]), head)
	if err != nil || !found {
		return EpochRecord{}, false, err
	}
	if len(value) != epochRecordLen {
		return EpochRecord{}, false, fmt.Errorf("tenantclient: Epochs entry is %d bytes, expected %d", len(value), epochRecordLen)
	}
	var rec EpochRecord
	rec.Epoch = binary.LittleEndian.Uint32(value[0:4])
	copy(rec.Writer[:], value[4:36])
	copy(rec.GroupHash[:], value[36:68])
	rec.Deposit = binary.LittleEndian.Uint64(value[68:76])
	return rec, true, nil
}

// checkEpochRecord is the rule for a record that exists: only the same writer, group hash and epoch 1 may
// continue. Anything else is refused, and nothing is changed.
func checkEpochRecord(rec EpochRecord, writer, groupHash [32]byte) error {
	if rec.Writer == writer && rec.GroupHash == groupHash && rec.Epoch == 1 {
		return nil
	}
	return fmt.Errorf("%w: stored writer %x, epoch %d, group hash %x; this order needs writer %x, epoch 1, group hash %x. Nothing was changed",
		ErrEpochRecordMismatch, rec.Writer, rec.Epoch, rec.GroupHash, writer, groupHash)
}

// EnsureEpochRecord makes the record of this database exist, with the writer and group hash of this order, before
// its spec is delivered. Rules: read the finalized record first; present and identical:
// continue without signing; present and different: refuse without changing it; absent: submit `create`, then
// poll the FINALIZED record. A refused or timed-out submission is followed by one more read, and the same rules
// apply. The record, not the transaction, is the end condition.
func EnsureEpochRecord(ctx context.Context, ch epochChain, owner, resource, writer, groupHash [32]byte,
	timeout, poll time.Duration) error {
	rec, found, err := ReadEpochRecord(ctx, ch, owner, resource)
	if err != nil {
		return err
	}
	if found {
		return checkEpochRecord(rec, writer, groupHash)
	}
	submitErr := ch.SubmitCall(ctx, EncodeEpochCreateCall(resource, writer, groupHash))
	deadline := time.Now().Add(timeout)
	for {
		rec, found, err = ReadEpochRecord(ctx, ch, owner, resource)
		if err != nil {
			return err
		}
		if found {
			return checkEpochRecord(rec, writer, groupHash)
		}
		if time.Now().After(deadline) {
			if submitErr != nil {
				return fmt.Errorf("%w (the submission failed: %v)", ErrEpochRecordPending, submitErr)
			}
			return ErrEpochRecordPending
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// RemoveEpochRecord submits `remove(resource)` and waits until the finalized record is gone. The caller has checked
// that the lease is over, and has written its removal mark before calling this. A record that is already gone is
// done: nothing is sent.
func RemoveEpochRecord(ctx context.Context, ch epochChain, owner, resource [32]byte, timeout, poll time.Duration) error {
	if _, found, err := ReadEpochRecord(ctx, ch, owner, resource); err != nil {
		return err
	} else if !found {
		return nil
	}
	submitErr := ch.SubmitCall(ctx, EncodeEpochRemoveCall(resource))
	deadline := time.Now().Add(timeout)
	for {
		_, found, err := ReadEpochRecord(ctx, ch, owner, resource)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		if time.Now().After(deadline) {
			if submitErr != nil {
				return fmt.Errorf("%w: the removal was not finalized (the submission failed: %v)", ErrEpochRecordPending, submitErr)
			}
			return fmt.Errorf("%w: the removal was not finalized in time; run the same command again", ErrEpochRecordPending)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// clientEpochChain adapts a Client to epochChain.
type clientEpochChain struct{ c *Client }

// EpochChain is the chain access of the record steps, for a Client.
func EpochChain(c *Client) epochChain { return clientEpochChain{c: c} }

func (a clientEpochChain) FinalizedHead(ctx context.Context) (string, error) {
	return a.c.rpc.FinalizedHead(ctx)
}

func (a clientEpochChain) Storage(ctx context.Context, key, head string) ([]byte, bool, error) {
	return a.c.rpc.Storage(ctx, key, head)
}

func (a clientEpochChain) SubmitCall(ctx context.Context, call []byte) error {
	if err := a.c.EnsureVersion(ctx); err != nil {
		return err
	}
	version, err := a.c.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	genesis, err := a.c.signingGenesis(ctx)
	if err != nil {
		return err
	}
	nonce, err := a.c.AccountNonce(ctx)
	if err != nil {
		return err
	}
	_, err = a.c.SignAndSubmit(ctx, call, nonce, version, genesis)
	return err
}
