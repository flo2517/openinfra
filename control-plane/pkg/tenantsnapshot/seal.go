package tenantsnapshot

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Constants of ADR-057 §3.2 and Amendment 1 §B–C.
const (
	BlockSize      = 4096
	BlocksPerChunk = 256
	PassSaltSize   = 32
	// MaxStreamLen bounds the stream a restore accepts (1 TiB). It keeps every
	// block count below 2^28, so no length computation can wrap.
	MaxStreamLen   = 1 << 40
	sealedBlockLen = BlockSize + chacha20poly1305.Overhead
	domainLeaf     = "openinfra-snapshot-leaf-v1\x00"
	domainNode     = "openinfra-snapshot-node-v1\x00"
	domainRoot     = "openinfra-snapshot-root-v1\x00"
	domainBlockAAD = "openinfra-snapshot-block-v1\x00"
	domainBlockKey = "openinfra-snapshot-block-key-v1\x00"
)

var (
	ErrChunkDigest  = errors.New("tenantsnapshot: chunk digest mismatch")
	ErrChunkLen     = errors.New("tenantsnapshot: chunk length or cut mismatch")
	ErrBlockAuth    = errors.New("tenantsnapshot: block authentication failed")
	ErrContentRoot  = errors.New("tenantsnapshot: content root mismatch")
	ErrPadding      = errors.New("tenantsnapshot: non-zero padding in last block")
	ErrChunkMissing = errors.New("tenantsnapshot: chunk fetch returned nothing")
	ErrStreamLen    = errors.New("tenantsnapshot: stream length out of range")
	ErrSealerUsed   = errors.New("tenantsnapshot: sealer already used; a new pass needs a new DEK and snapshot id")
)

// ChunkInfo describes one stored chunk of a snapshot (ADR-057 §3.3 chunks[]).
type ChunkInfo struct {
	Index            uint32
	CiphertextDigest [32]byte
	CiphertextLen    uint64
}

// Summary is what the manifest records about one pass over the stream.
type Summary struct {
	StreamLen   uint64
	ContentRoot [32]byte
	PassSalt    [PassSaltSize]byte // pass_salt: fresh per pass, feeds the block key
	Chunks      []ChunkInfo
}

// Sealer encrypts one pass over a stream. It is single-use: a second Seal is an
// error, so one DEK and snapshot ID never encrypt two passes (Amendment 1 §C).
// A retry is a new order with a new DEK and snapshot ID.
type Sealer struct {
	dek  [32]byte
	id   [32]byte
	used bool
}

// NewSealer binds a fresh DEK and snapshot ID for exactly one pass.
func NewSealer(dek, snapshotID [32]byte) *Sealer {
	return &Sealer{dek: dek, id: snapshotID}
}

// Opener verifies and decrypts a stored snapshot. It is a separate type so that
// the restore path cannot seal by mistake.
type Opener struct {
	dek [32]byte
	id  [32]byte
}

// NewOpener binds the DEK and snapshot ID of a snapshot to restore.
func NewOpener(dek, snapshotID [32]byte) *Opener {
	return &Opener{dek: dek, id: snapshotID}
}

// blockAEAD derives the block key of one pass: HKDF-SHA256 over the DEK, with
// pass_salt as salt and the snapshot ID in the info string.
func blockAEAD(dek, id [32]byte, passSalt [PassSaltSize]byte) (cipher.AEAD, error) {
	info := append([]byte(domainBlockKey), id[:]...)
	r := hkdf.New(func() hash.Hash { return sha256.New() }, dek[:], passSalt[:], info)
	var key [chacha20poly1305.KeySize]byte
	if _, err := io.ReadFull(r, key[:]); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key[:])
}

func nonceFor(index uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(n, index)
	return n
}

func blockAAD(id [32]byte, index uint64) []byte {
	var b bytes.Buffer
	b.WriteString(domainBlockAAD)
	b.Write(id[:])
	var idx [8]byte
	binary.LittleEndian.PutUint64(idx[:], index)
	b.Write(idx[:])
	return b.Bytes()
}

// Seal reads the ARCHIVE_V1 stream from r, calls emit once per chunk with its
// ciphertext, and returns the summary. Chunks are cut every 256 blocks, the
// last one shorter. The pass can run only once.
func (s *Sealer) Seal(r io.Reader, emit func(c ChunkInfo, ciphertext []byte) error) (Summary, error) {
	if s.used {
		return Summary{}, ErrSealerUsed
	}
	s.used = true
	var sum Summary
	if _, err := rand.Read(sum.PassSalt[:]); err != nil {
		return Summary{}, err
	}
	aead, err := blockAEAD(s.dek, s.id, sum.PassSalt)
	if err != nil {
		return Summary{}, err
	}
	var (
		leaves   [][32]byte
		streamN  uint64
		chunkBuf bytes.Buffer
		block    = make([]byte, BlockSize)
	)
	flush := func() error {
		if chunkBuf.Len() == 0 {
			return nil
		}
		info := ChunkInfo{
			Index:            uint32(len(sum.Chunks)),
			CiphertextDigest: sha256.Sum256(chunkBuf.Bytes()),
			CiphertextLen:    uint64(chunkBuf.Len()),
		}
		sum.Chunks = append(sum.Chunks, info)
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
		if streamN > MaxStreamLen {
			return Summary{}, ErrStreamLen
		}
		for i := n; i < BlockSize; i++ {
			block[i] = 0 // zero padding of the last block (Amendment 1 §B)
		}
		idx := uint64(len(leaves))
		leaves = append(leaves, leafHash(idx, block))
		chunkBuf.Write(aead.Seal(nil, nonceFor(idx), block, blockAAD(s.id, idx)))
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
		return Summary{}, ErrStreamLen
	}
	sum.StreamLen = streamN
	sum.ContentRoot = contentRoot(treeRoot(leaves), streamN)
	return sum, nil
}

// Open decrypts and verifies a stored snapshot. fetch returns the ciphertext of
// chunk i. Plaintext is written to out block by block, after each block
// authenticates, so out is STAGING: the caller must treat it as unverified
// until Open returns nil, and must not mount or publish it before then.
func (o *Opener) Open(sum Summary, fetch func(i uint32) ([]byte, error), out io.Writer) error {
	if sum.StreamLen == 0 || sum.StreamLen > MaxStreamLen {
		return ErrStreamLen
	}
	aead, err := blockAEAD(o.dek, o.id, sum.PassSalt)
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
		// Canonical cut: every chunk but the last holds exactly 256 blocks.
		blocksHere := uint64(BlocksPerChunk)
		if rest := nBlocks - uint64(ci)*BlocksPerChunk; rest < blocksHere {
			blocksHere = rest
		}
		if info.CiphertextLen != blocksHere*sealedBlockLen {
			return fmt.Errorf("%w: chunk %d has %d bytes, want %d", ErrChunkLen, ci, info.CiphertextLen, blocksHere*sealedBlockLen)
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
		for off := 0; off < len(ct); off += sealedBlockLen {
			idx := uint64(len(leaves))
			pt, err := aead.Open(nil, nonceFor(idx), ct[off:off+sealedBlockLen], blockAAD(o.id, idx))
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
	if uint64(len(leaves)) != nBlocks || written != sum.StreamLen {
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
