package tenantsnapshot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ManifestV1 is the signed snapshot manifest (ADR-057 §3.3, Amendment 2). Its
// bytes are this fixed encoding, not protobuf, so the signature covers exactly
// the bytes that a verifier decodes.
type ManifestV1 struct {
	SnapshotID     [32]byte
	ChainGenesis   [32]byte
	TenantKeyID    [32]byte
	TenantPub      []byte // Composite65 public key; blake2b-256 of it is TenantKeyID
	StreamLen      uint64
	ContentRoot    [32]byte
	PassSalt       [PassSaltSize]byte
	CommitSalt     [32]byte
	CreatedAtBlock uint64
	Consistency    uint8 // ConsistencyCrash or ConsistencyQuiesced
	Chunks         []ChunkInfo
}

const (
	manifestMagic        = "OISNAPMF"
	manifestFormatV1     = 1
	serializationArchive = 1
	ConsistencyCrash     = 1
	ConsistencyQuiesced  = 2
	// maxManifestChunks follows from MaxStreamLen: 2^40 bytes is 2^28 blocks,
	// which is 2^20 chunks of 256 blocks.
	maxManifestChunks = 1 << 20
	maxTenantPubLen   = 4096
)

var (
	ErrManifestEncoding = errors.New("tenantsnapshot: malformed manifest")
	ErrAnchorMismatch   = errors.New("tenantsnapshot: manifest does not match the verifier's anchor")
)

// Encode returns the canonical bytes of the manifest. Field order is fixed:
//
//	magic[8] "OISNAPMF" | u16 format=1 | snapshot_id[32] | chain_genesis[32] |
//	tenant_key_id[32] | u16 tsi_len | tsi_pub[tsi_len] | u8 serialization=1 |
//	u32 block_size=4096 | u64 stream_len | content_root[32] | pass_salt[32] |
//	commit_salt[32] | u64 created_at_block | u8 consistency | u8 reserved=0 |
//	u32 chunk_count | chunk_count × (u32 index | digest[32] | u64 ciphertext_len)
//
// All integers are little-endian. parent_snapshot_id of v1 is absent: incremental
// snapshots need their own format version.
func (m ManifestV1) Encode() ([]byte, error) {
	if len(m.TenantPub) == 0 || len(m.TenantPub) > maxTenantPubLen {
		return nil, fmt.Errorf("%w: tenant public key length", ErrManifestEncoding)
	}
	if m.Consistency != ConsistencyCrash && m.Consistency != ConsistencyQuiesced {
		return nil, fmt.Errorf("%w: consistency %d", ErrManifestEncoding, m.Consistency)
	}
	if len(m.Chunks) > maxManifestChunks {
		return nil, fmt.Errorf("%w: too many chunks", ErrManifestEncoding)
	}
	// Review M1b: Encode applies the same rules as DecodeManifestV1, so no
	// manifest can be produced that the verifier would refuse.
	if m.StreamLen == 0 || m.StreamLen > MaxStreamLen {
		return nil, ErrStreamLen
	}
	nBlocks := (m.StreamLen + BlockSize - 1) / BlockSize
	if uint64(len(m.Chunks)) != (nBlocks+BlocksPerChunk-1)/BlocksPerChunk {
		return nil, fmt.Errorf("%w: chunk count does not match stream length", ErrManifestEncoding)
	}
	var b bytes.Buffer
	b.WriteString(manifestMagic)
	w := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	w(uint16(manifestFormatV1))
	b.Write(m.SnapshotID[:])
	b.Write(m.ChainGenesis[:])
	b.Write(m.TenantKeyID[:])
	w(uint16(len(m.TenantPub)))
	b.Write(m.TenantPub)
	w(uint8(serializationArchive))
	w(uint32(BlockSize))
	w(m.StreamLen)
	b.Write(m.ContentRoot[:])
	b.Write(m.PassSalt[:])
	b.Write(m.CommitSalt[:])
	w(m.CreatedAtBlock)
	w(m.Consistency)
	w(uint8(0))
	w(uint32(len(m.Chunks)))
	for i, c := range m.Chunks {
		if c.Index != uint32(i) {
			return nil, fmt.Errorf("%w: chunk index %d at position %d", ErrManifestEncoding, c.Index, i)
		}
		w(c.Index)
		b.Write(c.CiphertextDigest[:])
		w(c.CiphertextLen)
	}
	return b.Bytes(), nil
}

// DecodeManifestV1 parses canonical manifest bytes. It refuses any other
// encoding, trailing bytes, a non-zero reserved field, and a chunk count that
// does not match stream_len under the canonical cut.
func DecodeManifestV1(data []byte) (ManifestV1, error) {
	var m ManifestV1
	r := bytes.NewReader(data)
	get := func(v any) error { return binary.Read(r, binary.LittleEndian, v) }
	var magic [8]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != manifestMagic {
		return m, fmt.Errorf("%w: magic", ErrManifestEncoding)
	}
	var format uint16
	if err := get(&format); err != nil || format != manifestFormatV1 {
		return m, fmt.Errorf("%w: format", ErrManifestEncoding)
	}
	read := func(dst []byte) error {
		if _, err := io.ReadFull(r, dst); err != nil {
			return fmt.Errorf("%w: truncated", ErrManifestEncoding)
		}
		return nil
	}
	if err := read(m.SnapshotID[:]); err != nil {
		return m, err
	}
	if err := read(m.ChainGenesis[:]); err != nil {
		return m, err
	}
	if err := read(m.TenantKeyID[:]); err != nil {
		return m, err
	}
	var tsiLen uint16
	if err := get(&tsiLen); err != nil || tsiLen == 0 || int(tsiLen) > maxTenantPubLen {
		return m, fmt.Errorf("%w: tenant public key length", ErrManifestEncoding)
	}
	m.TenantPub = make([]byte, tsiLen)
	if err := read(m.TenantPub); err != nil {
		return m, err
	}
	var ser uint8
	var bs uint32
	if err := get(&ser); err != nil || ser != serializationArchive {
		return m, fmt.Errorf("%w: serialization", ErrManifestEncoding)
	}
	if err := get(&bs); err != nil || bs != BlockSize {
		return m, fmt.Errorf("%w: block size", ErrManifestEncoding)
	}
	if err := get(&m.StreamLen); err != nil {
		return m, fmt.Errorf("%w: truncated", ErrManifestEncoding)
	}
	if err := read(m.ContentRoot[:]); err != nil {
		return m, err
	}
	if err := read(m.PassSalt[:]); err != nil {
		return m, err
	}
	if err := read(m.CommitSalt[:]); err != nil {
		return m, err
	}
	if err := get(&m.CreatedAtBlock); err != nil {
		return m, fmt.Errorf("%w: truncated", ErrManifestEncoding)
	}
	var reserved uint8
	if err := get(&m.Consistency); err != nil || (m.Consistency != ConsistencyCrash && m.Consistency != ConsistencyQuiesced) {
		return m, fmt.Errorf("%w: consistency", ErrManifestEncoding)
	}
	if err := get(&reserved); err != nil || reserved != 0 {
		return m, fmt.Errorf("%w: reserved field", ErrManifestEncoding)
	}
	var count uint32
	if err := get(&count); err != nil {
		return m, fmt.Errorf("%w: truncated", ErrManifestEncoding)
	}
	if m.StreamLen == 0 || m.StreamLen > MaxStreamLen {
		return m, ErrStreamLen
	}
	nBlocks := (m.StreamLen + BlockSize - 1) / BlockSize
	if uint64(count) != (nBlocks+BlocksPerChunk-1)/BlocksPerChunk {
		return m, fmt.Errorf("%w: chunk count %d does not match stream length", ErrManifestEncoding, count)
	}
	// Security review M1e: each chunk record is 44 bytes (index, digest, length).
	// Refuse a count the input cannot hold before the slice is allocated, so a
	// short input cannot ask for tens of megabytes.
	const chunkRecordLen = 4 + 32 + 8
	if uint64(r.Len()) < uint64(count)*chunkRecordLen {
		return m, fmt.Errorf("%w: truncated", ErrManifestEncoding)
	}
	m.Chunks = make([]ChunkInfo, count)
	for i := range m.Chunks {
		c := &m.Chunks[i]
		if err := get(&c.Index); err != nil || c.Index != uint32(i) {
			return m, fmt.Errorf("%w: chunk index", ErrManifestEncoding)
		}
		if err := read(c.CiphertextDigest[:]); err != nil {
			return m, err
		}
		if err := get(&c.CiphertextLen); err != nil {
			return m, fmt.Errorf("%w: truncated", ErrManifestEncoding)
		}
	}
	if r.Len() != 0 {
		return m, fmt.Errorf("%w: %d trailing bytes", ErrManifestEncoding, r.Len())
	}
	return m, nil
}

// Summary returns the part of the manifest that Open consumes.
func (m ManifestV1) Summary() Summary {
	return Summary{StreamLen: m.StreamLen, ContentRoot: m.ContentRoot, PassSalt: m.PassSalt, Chunks: m.Chunks}
}

// Anchor is what the verifier knows without trusting the manifest: the tenant
// key from the lease or the on-chain commitment, the chain it is on, the
// snapshot it asked for, and the DEK it holds for that snapshot.
type Anchor struct {
	TenantKeyID  [32]byte
	TenantPub    []byte
	ChainGenesis [32]byte
	SnapshotID   [32]byte
	DEK          [32]byte
}

// OpenSnapshot is the single verification entry point (security review M1):
// it checks the signature over the exact manifest bytes, then decodes the
// summary from those same bytes, then compares them with the anchor, then
// opens the chunks. Plaintext goes to out as staging; see Opener.Open.
func OpenSnapshot(a Anchor, manifestBytes, sig []byte, fetch func(uint32) ([]byte, error), out io.Writer) error {
	// Review M1a: the signature is checked before any field is decoded, so an
	// unsigned manifest cannot make the verifier allocate.
	if err := VerifyManifest(a.TenantKeyID, a.TenantPub, a.ChainGenesis, a.SnapshotID, manifestBytes, sig); err != nil {
		return err
	}
	m, err := DecodeManifestV1(manifestBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(m.TenantPub, a.TenantPub) || m.TenantKeyID != a.TenantKeyID ||
		m.ChainGenesis != a.ChainGenesis || m.SnapshotID != a.SnapshotID {
		return ErrAnchorMismatch
	}
	return NewOpener(a.DEK, a.SnapshotID).Open(m.Summary(), fetch, out)
}
