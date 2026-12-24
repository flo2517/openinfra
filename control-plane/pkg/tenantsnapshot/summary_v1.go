package tenantsnapshot

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// SummaryV1 is the pass summary an Agent returns for one pass (ADR-057 Amendment 9). It is the
// plaintext of the sealed manifest return. The tenant's client decodes it, checks it against its own
// order and the stored chunks, and then builds and signs the manifest (§4.1 step 4, Amendment 2).
// The bytes have their own magic, so a summary is never read as a manifest.
type SummaryV1 struct {
	SnapshotID    [32]byte
	ChainGenesis  [32]byte
	LeaseID       uint64
	OrderSequence uint64
	VolumeID      [32]byte
	StreamLen     uint64
	ContentRoot   [32]byte
	PassSalt      [PassSaltSize]byte
	Consistency   uint8 // ConsistencyCrash or ConsistencyQuiesced
	Chunks        []ChunkInfo
}

const (
	summaryMagic       = "OISNAPSM"
	summaryFormatV1    = 1
	summaryChunkRecord = 4 + 32 + 8
	summaryMaxChunks   = 1 << 20
)

// ErrSummaryEncoding is returned for any summary the layout does not allow.
var ErrSummaryEncoding = fmt.Errorf("tenantsnapshot: malformed pass summary")

// canonicalChunkCount is the number of chunks of the canonical cut: 256 sealed blocks per chunk.
func canonicalChunkCount(streamLen uint64) uint64 {
	blocks := (streamLen + BlockSize - 1) / BlockSize
	return (blocks + BlocksPerChunk - 1) / BlocksPerChunk
}

// check applies the rules both encoder and decoder share.
func (s SummaryV1) check() error {
	if s.Consistency != ConsistencyCrash && s.Consistency != ConsistencyQuiesced {
		return fmt.Errorf("%w: consistency %d", ErrSummaryEncoding, s.Consistency)
	}
	if s.StreamLen == 0 || s.StreamLen > MaxStreamLen {
		return ErrStreamLen
	}
	if uint64(len(s.Chunks)) > summaryMaxChunks {
		return fmt.Errorf("%w: too many chunks", ErrSummaryEncoding)
	}
	if uint64(len(s.Chunks)) != canonicalChunkCount(s.StreamLen) {
		return fmt.Errorf("%w: chunk count does not match stream length", ErrSummaryEncoding)
	}
	for i, c := range s.Chunks {
		if c.Index != uint32(i) {
			return fmt.Errorf("%w: chunk index %d at position %d", ErrSummaryEncoding, c.Index, i)
		}
	}
	// Each chunk's length is the sealed size of the blocks its place in the cut holds.
	nBlocks := (s.StreamLen + BlockSize - 1) / BlockSize
	for i, c := range s.Chunks {
		here := uint64(BlocksPerChunk)
		if rest := nBlocks - uint64(i)*BlocksPerChunk; rest < here {
			here = rest
		}
		if c.CiphertextLen != here*uint64(sealedBlockLen) {
			return fmt.Errorf("%w: chunk %d length %d is not its cut", ErrSummaryEncoding, i, c.CiphertextLen)
		}
	}
	return nil
}

// Encode returns the canonical bytes of the summary. Field order is fixed:
//
//	magic[8] "OISNAPSM" | u16 format=1 | snapshot_id[32] | chain_genesis[32] | u64 lease_id |
//	u64 order_sequence | volume_id[32] | u8 serialization=1 | u32 block_size=4096 | u64 stream_len |
//	content_root[32] | pass_salt[32] | u8 consistency | u8 reserved=0 | u32 chunk_count |
//	chunk_count × (u32 index | ciphertext_digest[32] | u64 ciphertext_len)
//
// All integers are little-endian. Encode refuses exactly what DecodeSummaryV1 refuses.
func (s SummaryV1) Encode() ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(summaryMagic)
	w := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	w(uint16(summaryFormatV1))
	b.Write(s.SnapshotID[:])
	b.Write(s.ChainGenesis[:])
	w(s.LeaseID)
	w(s.OrderSequence)
	b.Write(s.VolumeID[:])
	w(uint8(serializationArchive))
	w(uint32(BlockSize))
	w(s.StreamLen)
	b.Write(s.ContentRoot[:])
	b.Write(s.PassSalt[:])
	w(s.Consistency)
	w(uint8(0))
	w(uint32(len(s.Chunks)))
	for _, c := range s.Chunks {
		w(c.Index)
		b.Write(c.CiphertextDigest[:])
		w(c.CiphertextLen)
	}
	return b.Bytes(), nil
}

// DecodeSummaryV1 parses canonical summary bytes. It refuses a wrong magic or format, a serialization,
// block size, consistency or reserved byte it does not know, a stream length out of range, a chunk count
// that is not the canonical cut, a chunk whose index is not its position, a chunk whose length is not its cut,
// and trailing bytes.
func DecodeSummaryV1(data []byte) (SummaryV1, error) {
	var s SummaryV1
	r := bytes.NewReader(data)
	get := func(v any) error { return binary.Read(r, binary.LittleEndian, v) }
	read := func(dst []byte) error {
		if _, err := io.ReadFull(r, dst); err != nil {
			return fmt.Errorf("%w: truncated", ErrSummaryEncoding)
		}
		return nil
	}
	var magic [8]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != summaryMagic {
		return s, fmt.Errorf("%w: magic", ErrSummaryEncoding)
	}
	var format uint16
	if err := get(&format); err != nil || format != summaryFormatV1 {
		return s, fmt.Errorf("%w: format", ErrSummaryEncoding)
	}
	if err := read(s.SnapshotID[:]); err != nil {
		return s, err
	}
	if err := read(s.ChainGenesis[:]); err != nil {
		return s, err
	}
	if err := get(&s.LeaseID); err != nil {
		return s, fmt.Errorf("%w: truncated", ErrSummaryEncoding)
	}
	if err := get(&s.OrderSequence); err != nil {
		return s, fmt.Errorf("%w: truncated", ErrSummaryEncoding)
	}
	if err := read(s.VolumeID[:]); err != nil {
		return s, err
	}
	var ser uint8
	if err := get(&ser); err != nil || ser != serializationArchive {
		return s, fmt.Errorf("%w: serialization", ErrSummaryEncoding)
	}
	var bs uint32
	if err := get(&bs); err != nil || bs != BlockSize {
		return s, fmt.Errorf("%w: block size", ErrSummaryEncoding)
	}
	if err := get(&s.StreamLen); err != nil {
		return s, fmt.Errorf("%w: truncated", ErrSummaryEncoding)
	}
	if err := read(s.ContentRoot[:]); err != nil {
		return s, err
	}
	if err := read(s.PassSalt[:]); err != nil {
		return s, err
	}
	if err := get(&s.Consistency); err != nil || (s.Consistency != ConsistencyCrash && s.Consistency != ConsistencyQuiesced) {
		return s, fmt.Errorf("%w: consistency", ErrSummaryEncoding)
	}
	var reserved uint8
	if err := get(&reserved); err != nil || reserved != 0 {
		return s, fmt.Errorf("%w: reserved field", ErrSummaryEncoding)
	}
	var count uint32
	if err := get(&count); err != nil {
		return s, fmt.Errorf("%w: truncated", ErrSummaryEncoding)
	}
	if s.StreamLen == 0 || s.StreamLen > MaxStreamLen {
		return s, ErrStreamLen
	}
	if uint64(count) != canonicalChunkCount(s.StreamLen) {
		return s, fmt.Errorf("%w: chunk count %d does not match stream length", ErrSummaryEncoding, count)
	}
	// A count the input cannot hold is refused before the slice is allocated.
	if uint64(r.Len()) < uint64(count)*summaryChunkRecord {
		return s, fmt.Errorf("%w: truncated", ErrSummaryEncoding)
	}
	s.Chunks = make([]ChunkInfo, count)
	for i := range s.Chunks {
		c := &s.Chunks[i]
		if err := get(&c.Index); err != nil || c.Index != uint32(i) {
			return s, fmt.Errorf("%w: chunk index", ErrSummaryEncoding)
		}
		if err := read(c.CiphertextDigest[:]); err != nil {
			return s, err
		}
		if err := get(&c.CiphertextLen); err != nil {
			return s, fmt.Errorf("%w: truncated", ErrSummaryEncoding)
		}
	}
	if r.Len() != 0 {
		return s, fmt.Errorf("%w: %d trailing bytes", ErrSummaryEncoding, r.Len())
	}
	if err := s.check(); err != nil {
		return s, err
	}
	return s, nil
}
