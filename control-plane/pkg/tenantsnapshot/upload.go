package tenantsnapshot

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
)

// ObjectPut stores one ordinary object under name. The storage client's Put
// satisfies it through a closure, so this package does not import the client.
type ObjectPut func(ctx context.Context, name string, source io.Reader) error

// ObjectGet returns the whole object stored under name.
type ObjectGet func(ctx context.Context, name string) ([]byte, error)

// ObjectNames are the object names of one snapshot (third way, ADR-057 §2
// amendment note): each sealed chunk is an ordinary object of the storage
// client, which encrypts it again. The manifest and its signature are objects too.
func ObjectNames(snapshotID [32]byte) (chunk func(i uint32) string, manifest, signature string) {
	base := "snapshots/" + hex.EncodeToString(snapshotID[:])
	return func(i uint32) string { return fmt.Sprintf("%s/chunks/%08d", base, i) },
		base + "/manifest", base + "/signature"
}

// UploadSnapshot writes the sealed chunks, then the manifest, then its
// signature. The manifest is written last, so a snapshot without a manifest
// is never readable as complete. ciphertext returns the chunk bytes the sealer
// emitted, indexed as in the summary.
func UploadSnapshot(ctx context.Context, put ObjectPut, snapshotID [32]byte, manifestBytes, sig []byte,
	ciphertext func(i uint32) ([]byte, error), chunks []ChunkInfo) error {
	name, manifestName, sigName := ObjectNames(snapshotID)
	for _, c := range chunks {
		ct, err := ciphertext(c.Index)
		if err != nil {
			return err
		}
		if err := put(ctx, name(c.Index), bytes.NewReader(ct)); err != nil {
			return fmt.Errorf("chunk %d: %w", c.Index, err)
		}
	}
	if err := put(ctx, manifestName, bytes.NewReader(manifestBytes)); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if err := put(ctx, sigName, bytes.NewReader(sig)); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	return nil
}

// DownloadSnapshot reads the manifest and its signature, then returns a chunk
// fetcher for OpenSnapshot. Nothing is trusted until OpenSnapshot verifies it.
func DownloadSnapshot(ctx context.Context, get ObjectGet, snapshotID [32]byte) (manifestBytes, sig []byte, fetch func(uint32) ([]byte, error), err error) {
	name, manifestName, sigName := ObjectNames(snapshotID)
	if manifestBytes, err = get(ctx, manifestName); err != nil {
		return nil, nil, nil, err
	}
	if sig, err = get(ctx, sigName); err != nil {
		return nil, nil, nil, err
	}
	fetch = func(i uint32) ([]byte, error) { return get(ctx, name(i)) }
	return manifestBytes, sig, fetch, nil
}
