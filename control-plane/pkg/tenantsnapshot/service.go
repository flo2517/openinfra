package tenantsnapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/compositesig"
)

// CreateParams are the tenant's inputs for one snapshot. The DEK and snapshot
// ID are used for this one pass only.
type CreateParams struct {
	Key            *compositesig.PrivateKey
	ChainGenesis   [32]byte
	SnapshotID     [32]byte
	DEK            [32]byte
	CommitSalt     [32]byte
	CreatedAtBlock uint64
	Consistency    uint8
}

// CreateFailed is the error of a Create that failed after the snapshot's key
// was saved. Chunks is how many chunks the pass may have stored (zero when
// nothing was sealed yet). Pass SnapshotID and Chunks to Forget.
type CreateFailed struct {
	SnapshotID [32]byte
	Chunks     uint32
	Err        error
}

func (e *CreateFailed) Error() string {
	return fmt.Sprintf("tenantsnapshot: create %x: %v", e.SnapshotID[:4], e.Err)
}

func (e *CreateFailed) Unwrap() error { return e.Err }

// Create saves the snapshot's key in the vault first, so the key exists before
// any ciphertext does, and an ID already in the vault is refused there (the
// exclusive create is the reuse gate). Then it seals an ARCHIVE_V1 stream,
// uploads its chunks packed, and uploads the signed manifest and its signature.
// The stream must parse as ARCHIVE_V1.
//
// After a failed upload, the snapshot's objects may be partly stored and its key
// is in the vault. The caller calls Forget for that ID and takes a new ID for any
// retry: an ID is never reused.
func Create(ctx context.Context, vault *KeyVault, put ObjectPut, p CreateParams, stream []byte) (ManifestV1, error) {
	if vault == nil {
		return ManifestV1{}, errors.New("tenantsnapshot: Create needs the key vault")
	}
	if _, err := ParseArchiveV1(stream); err != nil {
		return ManifestV1{}, err
	}
	if err := vault.Save(p.SnapshotID, p.DEK); err != nil {
		return ManifestV1{}, err
	}
	var sealedChunks uint32
	failed := func(err error) error {
		return &CreateFailed{SnapshotID: p.SnapshotID, Chunks: sealedChunks, Err: err}
	}
	ciphers := map[uint32][]byte{}
	sum, err := NewSealer(p.DEK, p.SnapshotID).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		ciphers[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		return ManifestV1{}, failed(err)
	}
	sealedChunks = uint32(len(sum.Chunks))
	m := ManifestV1{
		SnapshotID:     p.SnapshotID,
		ChainGenesis:   p.ChainGenesis,
		TenantKeyID:    p.Key.ShortID(),
		TenantPub:      p.Key.PublicKey(),
		StreamLen:      sum.StreamLen,
		ContentRoot:    sum.ContentRoot,
		PassSalt:       sum.PassSalt,
		CommitSalt:     p.CommitSalt,
		CreatedAtBlock: p.CreatedAtBlock,
		Consistency:    p.Consistency,
		Chunks:         sum.Chunks,
	}
	man, err := m.Encode()
	if err != nil {
		return ManifestV1{}, failed(err)
	}
	sig, err := SignManifest(p.Key, p.ChainGenesis, p.SnapshotID, man)
	if err != nil {
		return ManifestV1{}, failed(err)
	}
	if err := UploadSnapshotPacked(ctx, put, p.SnapshotID, man, sig,
		func(i uint32) ([]byte, error) { return ciphers[i], nil }, sum.Chunks); err != nil {
		return ManifestV1{}, failed(err)
	}
	return m, nil
}

// Verify checks the signature, the manifest and every chunk of a stored
// snapshot against the anchor, without writing any plaintext anywhere.
func Verify(ctx context.Context, get ObjectGet, a Anchor) error {
	man, sig, fetch, err := DownloadSnapshotPacked(ctx, get, a.SnapshotID)
	if err != nil {
		return err
	}
	return OpenSnapshot(a, man, sig, fetch, io.Discard)
}

// Restore verifies a stored snapshot and extracts it into dst, an empty
// staging directory. The whole stream is held in memory; a streaming restore
// is a later slice.
func Restore(ctx context.Context, get ObjectGet, a Anchor, dst string) error {
	man, sig, fetch, err := DownloadSnapshotPacked(ctx, get, a.SnapshotID)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := OpenSnapshot(a, man, sig, fetch, &buf); err != nil {
		return err
	}
	m, err := DecodeManifestV1(man) // the bytes were verified by OpenSnapshot
	if err != nil {
		return err
	}
	return RestoreStream(buf.Bytes(), dst, m.ContentRoot)
}
