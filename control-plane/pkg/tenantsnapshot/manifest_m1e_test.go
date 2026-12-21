package tenantsnapshot

import (
	"encoding/binary"
	"errors"
	"runtime"
	"testing"
)

// Security review M1e: a header that claims the largest stream must be refused
// with a small allocation, not after the chunk slice is built.
func TestDecodeRefusesAClaimedChunkCountTheInputCannotHold(t *testing.T) {
	base := ManifestV1{
		SnapshotID:   [32]byte{1},
		ChainGenesis: [32]byte{2},
		TenantKeyID:  [32]byte{3},
		TenantPub:    make([]byte, 64),
		StreamLen:    BlockSize,
		Consistency:  ConsistencyCrash,
		Chunks:       []ChunkInfo{{Index: 0, CiphertextLen: 1}},
	}
	enc, err := base.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// Offsets: magic 8, format 2, three 32-byte IDs, tsi length 2, tsi, serialization 1, block size 4.
	off := 8 + 2 + 32*3 + 2 + len(base.TenantPub) + 1 + 4
	crafted := append([]byte(nil), enc[:off]...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], MaxStreamLen)
	crafted = append(crafted, tmp[:]...) // stream_len
	crafted = append(crafted, make([]byte, 32*3)...)
	crafted = append(crafted, make([]byte, 8)...) // created_at_block
	crafted = append(crafted, ConsistencyCrash, 0)
	nBlocks := uint64(MaxStreamLen / BlockSize)
	count := (nBlocks + BlocksPerChunk - 1) / BlocksPerChunk
	var c4 [4]byte
	binary.LittleEndian.PutUint32(c4[:], uint32(count))
	crafted = append(crafted, c4[:]...) // a count the input cannot hold

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = DecodeManifestV1(crafted)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrManifestEncoding) {
		t.Fatalf("want ErrManifestEncoding, got %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
		t.Fatalf("decoding allocated %d bytes for a %d-byte input", grew, len(crafted))
	}
}
