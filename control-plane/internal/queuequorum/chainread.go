package queuequorum

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/queueregistry"
)

// Snapshot is everything the producer reads from the chain for one append, all at one finalized
// head (QG59, QG61): the head's number and its block time (QG63), the present keys of the provider
// accounts, and the queue's registry record.
type Snapshot struct {
	Height    uint64
	BlockTime time.Time
	Keys      map[[32]byte][32]byte
	Record    queueregistry.Record
}

// SnapshotReader reads a Snapshot. A read error means nothing is sent.
type SnapshotReader interface {
	Read(ctx context.Context, accounts [][32]byte, owner, queueIDHash [32]byte) (Snapshot, error)
}

// RegistrarReader reads Snapshots through a read-only registrar. Every read is at one finalized
// head, found first.
type RegistrarReader struct {
	R      *blockchainbridge.Registrar
	Pallet string // the queue registry pallet; empty means the registry's default
}

// Read implements SnapshotReader.
func (k RegistrarReader) Read(ctx context.Context, accounts [][32]byte, owner, queueIDHash [32]byte) (Snapshot, error) {
	if k.R == nil {
		return Snapshot{}, errors.New("no registrar for finalized reads")
	}
	head, err := k.R.ReadHead(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	height, err := k.R.HeaderNumberAt(ctx, head)
	if err != nil {
		return Snapshot{}, err
	}
	ms, err := k.R.BlockTimeAt(ctx, head)
	if err != nil {
		return Snapshot{}, err
	}
	keys := make(map[[32]byte][32]byte, len(accounts))
	for _, a := range accounts {
		key, err := k.R.PresentKeyAt(ctx, head, a)
		if err != nil {
			return Snapshot{}, err
		}
		keys[a] = key
	}
	pallet := k.Pallet
	if pallet == "" {
		pallet = queueregistry.DefaultPallet
	}
	raw, found, err := k.R.StorageAt(ctx, head, "0x"+hex.EncodeToString(queueregistry.StorageKey(pallet, owner, queueIDHash)))
	if err != nil {
		return Snapshot{}, err
	}
	var rec queueregistry.Record
	if found {
		rec, err = queueregistry.DecodeRecord(raw)
		if err != nil {
			return Snapshot{}, err
		}
	}
	return Snapshot{Height: height, BlockTime: time.UnixMilli(int64(ms)), Keys: keys, Record: rec}, nil
}
