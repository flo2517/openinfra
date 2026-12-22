package tenantobjects

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"testing/iotest"

	"github.com/openinfra/network/internal/tenantsecrets"
)

func pattern(size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(i % 251)
	}
	return out
}

func sealBytes(t *testing.T, plain []byte, key tenantsecrets.DEK, id [16]byte) (blob []byte, leaves []Hash) {
	t.Helper()
	var sink bytes.Buffer
	size, leaves, err := sealObject(&sink, bytes.NewReader(plain), key, id)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if size != uint64(len(plain)) || uint64(sink.Len()) != blobSize(size) {
		t.Fatalf("size %d, blob %d; want %d and %d", size, sink.Len(), len(plain), blobSize(uint64(len(plain))))
	}
	return sink.Bytes(), leaves
}

func openBytes(blob []byte, size int, key tenantsecrets.DEK, id [16]byte) ([]byte, error) {
	aead, aad, err := chunkAEAD(key, id)
	if err != nil {
		return nil, err
	}
	count := uint64((len(blob) + LeafSize - 1) / LeafSize)
	var plain []byte
	for i := uint64(0); i < count; i++ {
		chunk, err := openChunk(aead, aad, blob[i*LeafSize:min(uint64(len(blob)), (i+1)*LeafSize)], i, count)
		if err != nil {
			return nil, err
		}
		plain = append(plain, chunk...)
	}
	return plain[:size], nil
}

func TestSealRoundTripAtEveryBoundary(t *testing.T) {
	var key tenantsecrets.DEK
	for _, size := range []int{0, 1, minPadded - 1, minPadded, minPadded + 1,
		plainChunk - 1, plainChunk, plainChunk + 1, LeafSize, 2 * plainChunk, 4 << 20, 4<<20 + 1} {
		plain := pattern(size)
		blob, leaves := sealBytes(t, plain, key, [16]byte{1})
		if uint64(len(leaves)) != chunkCount(paddedSize(uint64(size))) {
			t.Fatalf("size %d: %d leaves", size, len(leaves))
		}
		for i, leaf := range leaves {
			if LeafHash(blob[i*LeafSize:min(len(blob), (i+1)*LeafSize)]) != leaf {
				t.Fatalf("size %d: leaf %d is not a leaf of the blob", size, i)
			}
		}
		back, err := openBytes(blob, size, key, [16]byte{1})
		if err != nil || !bytes.Equal(back, plain) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}

func TestSealDoesNotDependOnHowTheSourceReads(t *testing.T) {
	var key tenantsecrets.DEK
	plain := pattern(plainChunk + 7)
	want, _ := sealBytes(t, plain, key, [16]byte{1})
	var sink bytes.Buffer
	if _, _, err := sealObject(&sink, iotest.DataErrReader(iotest.HalfReader(bytes.NewReader(plain))), key, [16]byte{1}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sink.Bytes(), want) {
		t.Fatal("a short-reading source gave another blob")
	}
	broken := iotest.TimeoutReader(bytes.NewReader(pattern(3 << 20)))
	if _, _, err := sealObject(io.Discard, broken, key, [16]byte{1}); !errors.Is(err, iotest.ErrTimeout) {
		t.Fatalf("a failing source: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestSealRefusesAnObjectAboveTheLimit(t *testing.T) {
	var key tenantsecrets.DEK
	if _, _, err := sealObject(io.Discard, io.LimitReader(zeros{}, MaxObjectSize+1), key, [16]byte{}); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("got %v", err)
	}
	size, _, err := sealObject(io.Discard, io.LimitReader(zeros{}, MaxObjectSize), key, [16]byte{})
	if err != nil || size != MaxObjectSize {
		t.Fatalf("the limit itself: %d, %v", size, err)
	}
}

func TestPadding(t *testing.T) {
	for _, c := range []struct{ size, padded uint64 }{
		{0, 65536}, {1, 65536}, {65536, 65536}, {65537, 131072}, {1<<20 + 1, 2 << 20}, {MaxObjectSize, MaxObjectSize},
	} {
		if got := paddedSize(c.size); got != c.padded {
			t.Errorf("paddedSize(%d) = %d, want %d", c.size, got, c.padded)
		}
	}
}

func TestAChangedTruncatedReorderedOrForeignChunkDoesNotOpen(t *testing.T) {
	var key tenantsecrets.DEK
	plain := pattern(2*plainChunk + 9)
	blob, _ := sealBytes(t, plain, key, [16]byte{1})
	open := func(changed []byte, id [16]byte) error {
		_, err := openBytes(changed, 0, key, id)
		return err
	}
	flipped := bytes.Clone(blob)
	flipped[LeafSize+3] ^= 1
	swapped := bytes.Clone(blob)
	copy(swapped[:LeafSize], blob[LeafSize:2*LeafSize])
	copy(swapped[LeafSize:2*LeafSize], blob[:LeafSize])
	for name, err := range map[string]error{
		"flipped":   open(flipped, [16]byte{1}),
		"truncated": open(blob[:2*LeafSize], [16]byte{1}),
		"reordered": open(swapped, [16]byte{1}),
		"foreign":   open(blob, [16]byte{2}),
	} {
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The vectors are shared with the node: provider-agent's agent-storage reads
// the same file.
func TestSharedMerkleVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../provider-agent/crates/agent-storage/testdata/merkle_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		LeafBytes int `json:"leaf_bytes"`
		Vectors   []struct {
			Size      int      `json:"size"`
			BlobID    string   `json:"blob_id"`
			PathIndex uint64   `json:"path_index"`
			Path      []string `json:"path"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.LeafBytes != LeafSize || len(file.Vectors) == 0 {
		t.Fatalf("leaf size %d, %d vectors", file.LeafBytes, len(file.Vectors))
	}
	for _, vector := range file.Vectors {
		blob := pattern(vector.Size)
		var leaves []Hash
		for i := 0; i < len(blob); i += LeafSize {
			leaves = append(leaves, LeafHash(blob[i:min(len(blob), i+LeafSize)]))
		}
		id, ok := root(leaves)
		if !ok || hex.EncodeToString(id[:]) != vector.BlobID {
			t.Fatalf("size %d: blob id %x", vector.Size, id)
		}
		path := make([]Hash, len(vector.Path))
		for i, sibling := range vector.Path {
			decoded, err := hex.DecodeString(sibling)
			if err != nil {
				t.Fatal(err)
			}
			path[i] = Hash(decoded)
		}
		start := int(vector.PathIndex) * LeafSize
		leaf := blob[start:min(len(blob), start+LeafSize)]
		if !verifyPath(id, leaf, vector.PathIndex, uint64(len(leaves)), path) {
			t.Fatalf("size %d: the path does not verify", vector.Size)
		}
		if verifyPath(id, append(bytes.Clone(leaf), 0), vector.PathIndex, uint64(len(leaves)), path) {
			t.Fatalf("size %d: another leaf verifies", vector.Size)
		}
	}
}

type cutShort struct{ left int }

func (c *cutShort) Read(p []byte) (int, error) {
	if c.left == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := min(len(p), c.left)
	c.left -= n
	return n, nil
}

func TestASourceCutShortIsNotAShorterObject(t *testing.T) {
	key, err := tenantsecrets.NewDEK()
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 10, plainChunk, plainChunk + 10} {
		_, _, err := sealObject(io.Discard, &cutShort{left: size}, key, [tenantsecrets.ObjectIDSize]byte{})
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%d bytes then cut: %v", size, err)
		}
	}
}
