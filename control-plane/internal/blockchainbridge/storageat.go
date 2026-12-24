package blockchainbridge

import (
	"context"
	"errors"
)

// StorageAt reads one raw storage key at the given finalized block hash. The second result is
// false when the key holds nothing. Any failure is an error.
func (r *Registrar) StorageAt(ctx context.Context, head, key string) ([]byte, bool, error) {
	return r.rpc.Storage(ctx, key, head)
}

// BlockTimeAt returns the block time of head in milliseconds, from Timestamp::Now (QG63).
func (r *Registrar) BlockTimeAt(ctx context.Context, head string) (uint64, error) {
	value, found, err := r.rpc.Storage(ctx, TimestampNowStorageKey(), head)
	if err != nil {
		return 0, err
	}
	if !found || len(value) != 8 {
		return 0, errTimestampShape
	}
	var ms uint64
	for i := 7; i >= 0; i-- {
		ms = ms<<8 | uint64(value[i])
	}
	return ms, nil
}

var errTimestampShape = errors.New("Timestamp::Now is missing or not 8 bytes")
