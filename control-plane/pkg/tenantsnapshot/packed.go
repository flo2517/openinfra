package tenantsnapshot

import (
	"bytes"
	"context"
	"fmt"
)

// Packing (ADR-057 Amendment 3): sealed chunks are stored in larger ordinary
// objects of up to ChunksPerObject chunks each, to avoid the storage client's
// power-of-two padding on one chunk per object. The location of a chunk is
// derived from its index and the fixed full-chunk size, so the manifest does
// not change.
const (
	ChunksPerObject = 63
	// ChunkCiphertextSize is the sealed size of a full chunk: 256 blocks of
	// 4096 bytes plus a 16-byte tag each.
	ChunkCiphertextSize = BlocksPerChunk * (BlockSize + 16)
)

// ChunkLocation returns the object number and byte offset of chunk i.
func ChunkLocation(i uint32) (object uint32, offset uint64) {
	object = i / ChunksPerObject
	offset = uint64(i%ChunksPerObject) * ChunkCiphertextSize
	return object, offset
}

// PackedObjectName is the storage name of packed object n of a snapshot.
func PackedObjectName(snapshotID [32]byte, n uint32) string {
	return fmt.Sprintf("snapshots/%x/objects/%08d", snapshotID, n)
}

// UploadSnapshotPacked writes the sealed chunks as packed objects, then the
// manifest, then its signature. It holds at most ChunksPerObject chunks in
// memory at a time (about 63 MiB on the tenant side).
func UploadSnapshotPacked(ctx context.Context, put ObjectPut, snapshotID [32]byte, manifestBytes, sig []byte,
	ciphertext func(i uint32) ([]byte, error), chunks []ChunkInfo) error {
	_, manifestName, sigName := ObjectNames(snapshotID)
	for start := 0; start < len(chunks); start += ChunksPerObject {
		end := start + ChunksPerObject
		if end > len(chunks) {
			end = len(chunks)
		}
		var buf bytes.Buffer
		for _, c := range chunks[start:end] {
			ct, err := ciphertext(c.Index)
			if err != nil {
				return err
			}
			if uint64(len(ct)) != c.CiphertextLen {
				return fmt.Errorf("chunk %d: length %d, want %d", c.Index, len(ct), c.CiphertextLen)
			}
			buf.Write(ct)
		}
		obj, _ := ChunkLocation(chunks[start].Index)
		if err := put(ctx, PackedObjectName(snapshotID, obj), &buf); err != nil {
			return fmt.Errorf("object %d: %w", obj, err)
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

// DownloadSnapshotPacked reads the manifest and signature, and returns a chunk
// fetcher that reads each packed object once and slices the chunks from it.
// A full chunk is ChunkCiphertextSize bytes; the last chunk of the snapshot is
// the rest of the last object. Open checks every length against the verified
// manifest, so the slice needs no decoding first.
func DownloadSnapshotPacked(ctx context.Context, get ObjectGet, snapshotID [32]byte) (manifestBytes, sig []byte, fetch func(uint32) ([]byte, error), err error) {
	_, manifestName, sigName := ObjectNames(snapshotID)
	if manifestBytes, err = get(ctx, manifestName); err != nil {
		return nil, nil, nil, err
	}
	if sig, err = get(ctx, sigName); err != nil {
		return nil, nil, nil, err
	}
	var cachedNo uint32
	var cached []byte
	haveCache := false
	fetch = func(i uint32) ([]byte, error) {
		obj, off := ChunkLocation(i)
		if !haveCache || obj != cachedNo {
			data, err := get(ctx, PackedObjectName(snapshotID, obj))
			if err != nil {
				return nil, err
			}
			cached, cachedNo, haveCache = data, obj, true
		}
		if off > uint64(len(cached)) {
			return nil, ErrChunkLen
		}
		end := off + ChunkCiphertextSize
		if end > uint64(len(cached)) {
			end = uint64(len(cached))
		}
		return cached[off:end], nil
	}
	return manifestBytes, sig, fetch, nil
}
