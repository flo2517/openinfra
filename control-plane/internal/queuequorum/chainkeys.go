package queuequorum

import (
	"context"
	"errors"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// RegistrarKeys reads present keys at the finalized head with a read-only registrar (QG59): one
// head for all accounts, then the number of that head, so the producer can see it move.
type RegistrarKeys struct {
	R *blockchainbridge.Registrar
}

// KeysAtFinalized implements KeyReader.
func (k RegistrarKeys) KeysAtFinalized(ctx context.Context, accounts [][32]byte) (uint64, map[[32]byte][32]byte, error) {
	if k.R == nil {
		return 0, nil, errors.New("no registrar for finalized reads")
	}
	head, err := k.R.ReadHead(ctx)
	if err != nil {
		return 0, nil, err
	}
	height, err := k.R.HeaderNumberAt(ctx, head)
	if err != nil {
		return 0, nil, err
	}
	out := make(map[[32]byte][32]byte, len(accounts))
	for _, a := range accounts {
		key, err := k.R.PresentKeyAt(ctx, head, a)
		if err != nil {
			return 0, nil, err
		}
		out[a] = key
	}
	return height, out, nil
}
