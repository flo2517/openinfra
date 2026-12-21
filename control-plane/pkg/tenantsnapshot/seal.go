package tenantsnapshot

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// Constants of ADR-057 §3.2.
const (
	BlockSize      = 4096
	BlocksPerChunk = 256
	sealedBlockLen = BlockSize + chacha20poly1305.Overhead
	domainLeaf     = "openinfra-snapshot-leaf-v1\x00"
	domainNode     = "openinfra-snapshot-node-v1\x00"
	domainRoot     = "openinfra-snapshot-root-v1\x00"
	domainBlockAAD = "openinfra-snapshot-block-v1\x00"
)

var (
	ErrChunkDigest  = errors.New("tenantsnapshot: chunk digest mismatch")
	ErrChunkLen     = errors.New("tenantsnapshot: chunk length mismatch")
	ErrBlockAuth    = errors.New("tenantsnapshot: block authentication failed")
	ErrContentRoot  = errors.New("tenantsnapshot: content root mismatch")
	ErrPadding      = errors.New("tenantsnapshot: non-zero padding in last block")
	ErrChunkMissing = errors.New("tenantsnapshot: chunk fetch returned nothing")
)

// ChunkInfo describes one stored chunk of a snapshot (ADR-057 §3.3 chunks[]).
type ChunkInfo struct {
	Index            uint32
	CiphertextDigest [32]byte
	CiphertextLen    uint64
}

// Summary is what the manifest records about the stream.
type Summary struct {
	StreamLen   uint64
	ContentRoot [32]byte
	Chunks      []ChunkInfo
}

// Sealer encrypts a stream block by block under one snapshot DEK and computes
// the content root in the same pass. A DEK must be used for one snapshot only.
type Sealer struct {
	aead       func() (cipher.AEAD, error)
	snapshotID [32]byte
	key        [32]byte
}

// NewSealer binds a DEK and a snapshot ID.
func NewSealer(key, snapshotID [32]byte) *Sealer {
	return &Sealer{
		key:        key,
		snapshotID: snapshotID,
		aead: func() (cipher.AEAD, error) {
			return chacha20poly1305.New(key[:])
		},
	}
}

func nonceFor(index uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(n, index)
	return n
}

func (s *Sealer) aad(index uint64) []byte {
	var b bytes.Buffer
	b.WriteString(domainBlockAAD)
	b.Write(s.snapshotID[:])
	var idx [8]byte
	binary.LittleEndian.PutUint64(idx[:], index)
	b.Write(idx[:])
	return b.Bytes()
}

// Seal reads the ARCHIVE_V1 stream from r, calls emit once per chunk with its
// ciphertext, and returns the summary. emit may be nil only in tests.
func (s *Sealer) Seal(r io.Reader, emit func(c ChunkInfo, ciphertext []byte) error) (Summary, error) {
	aead, err := s.aead()
	if err != nil {
		return Summary{}, err
	}
	var (
		leaves   [][32]byte
		streamN  uint64
		chunkBuf bytes.Buffer
		chunks   []ChunkInfo
		block    = make([]byte, BlockSize)
	)
	flush := func() error {
		if chunkBuf.Len() == 0 {
			return nil
		}
		info := ChunkInfo{
			Index:            uint32(len(chunks)),
			CiphertextDigest: sha256.Sum256(chunkBuf.Bytes()),
			CiphertextLen:    uint64(chunkBuf.Len()),
		}
		chunks = append(chunks, info)
		if emit != nil {
			if err := emit(info, chunkBuf.Bytes()); err != nil {
				return err
			}
		}
		chunkBuf.Reset()
		return nil
	}
	for {
		n, rerr := io.ReadFull(r, block)
		if n == 0 && errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil && !errors.Is(rerr, io.ErrUnexpectedEOF) && !errors.Is(rerr, io.EOF) {
			return Summary{}, rerr
		}
		streamN += uint64(n)
		for i := n; i < BlockSize; i++ {
			block[i] = 0 // zero padding of the last block (ADR-057 §3.1)
		}
		idx := uint64(len(leaves))
		leaves = append(leaves, leafHash(idx, block))
		chunkBuf.Write(aead.Seal(nil, nonceFor(idx), block, s.aad(idx)))
		if chunkBuf.Len() == BlocksPerChunk*sealedBlockLen {
			if err := flush(); err != nil {
				return Summary{}, err
			}
		}
		if n < BlockSize {
			break
		}
	}
	if err := flush(); err != nil {
		return Summary{}, err
	}
	if streamN == 0 {
		return Summary{}, errors.New("tenantsnapshot: empty stream")
	}
	return Summary{
		StreamLen:   streamN,
		ContentRoot: contentRoot(treeRoot(leaves), streamN),
		Chunks:      chunks,
	}, nil
}

// Open decrypts and verifies a stored snapshot. fetch returns the ciphertext
// of chunk i. Plaintext is written to out only after its block authenticates.
// The caller must treat out as unverified until Open returns nil.
func (s *Sealer) Open(sum Summary, fetch func(i uint32) ([]byte, error), out io.Writer) error {
	aead, err := s.aead()
	if err != nil {
		return err
	}
	nBlocks := (sum.StreamLen + BlockSize - 1) / BlockSize
	wantChunks := (nBlocks + BlocksPerChunk - 1) / BlocksPerChunk
	if uint64(len(sum.Chunks)) != wantChunks {
		return fmt.Errorf("%w: have %d chunks, want %d", ErrChunkLen, len(sum.Chunks), wantChunks)
	}
	var leaves [][32]byte
	written := uint64(0)
	for ci, info := range sum.Chunks {
		if info.Index != uint32(ci) {
			return fmt.Errorf("%w: chunk index %d at position %d", ErrChunkDigest, info.Index, ci)
		}
		ct, err := fetch(info.Index)
		if err != nil {
			return err
		}
		if ct == nil {
			return ErrChunkMissing
		}
		if uint64(len(ct)) != info.CiphertextLen || sha256.Sum256(ct) != info.CiphertextDigest {
			return ErrChunkDigest
		}
		if len(ct)%sealedBlockLen != 0 {
			return ErrChunkLen
		}
		for off := 0; off < len(ct); off += sealedBlockLen {
			idx := uint64(len(leaves))
			pt, err := aead.Open(nil, nonceFor(idx), ct[off:off+sealedBlockLen], s.aad(idx))
			if err != nil {
				return ErrBlockAuth
			}
			leaves = append(leaves, leafHash(idx, pt))
			take := uint64(BlockSize)
			if rest := sum.StreamLen - written; rest < take {
				take = rest
				for _, b := range pt[take:] {
					if b != 0 {
						return ErrPadding
					}
				}
			}
			if _, err := out.Write(pt[:take]); err != nil {
				return err
			}
			written += take
		}
	}
	if uint64(len(leaves)) != nBlocks {
		return fmt.Errorf("%w: block count", ErrChunkLen)
	}
	if contentRoot(treeRoot(leaves), sum.StreamLen) != sum.ContentRoot {
		return ErrContentRoot
	}
	return nil
}

func leafHash(index uint64, block []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainLeaf))
	var idx [8]byte
	binary.LittleEndian.PutUint64(idx[:], index)
	h.Write(idx[:])
	h.Write(block)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func nodeHash(l, r [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainNode))
	h.Write(l[:])
	h.Write(r[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// treeRoot folds the leaves pairwise; an odd node is promoted unchanged.
func treeRoot(leaves [][32]byte) [32]byte {
	level := leaves
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i+1 < len(level); i += 2 {
			next = append(next, nodeHash(level[i], level[i+1]))
		}
		if len(level)%2 == 1 {
			next = append(next, level[len(level)-1])
		}
		level = next
	}
	if len(level) == 0 {
		return [32]byte{}
	}
	return level[0]
}

func contentRoot(tree [32]byte, streamLen uint64) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainRoot))
	h.Write(tree[:])
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], streamLen)
	h.Write(l[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ContentRootOf computes the content root of a plaintext ARCHIVE_V1 stream.
func ContentRootOf(stream []byte) [32]byte {
	var leaves [][32]byte
	for off := 0; off < len(stream); off += BlockSize {
		var blk [BlockSize]byte
		copy(blk[:], stream[off:])
		leaves = append(leaves, leafHash(uint64(len(leaves)), blk[:]))
	}
	return contentRoot(treeRoot(leaves), uint64(len(stream)))
}
