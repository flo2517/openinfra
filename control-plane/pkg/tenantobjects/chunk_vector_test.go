package tenantobjects

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// The sealed-chunk vectors the Agent opens (ADR-077 RH6, agent-core object_seal). The writer
// here is the Go side of the format: the chunks are sealed as sealObject seals them. Set
// OPENINFRA_REGENERATE_SEALED_CHUNK_VECTORS=1 to rewrite the file.
type chunkVector struct {
	Key       string `json:"key"`
	ObjectID  string `json:"object_id"`
	Index     uint64 `json:"index"`
	Count     uint64 `json:"count"`
	Plaintext string `json:"plaintext"`
	Sealed    string `json:"sealed"`
}

func TestSealedChunkVectors(t *testing.T) {
	var key tenantsecrets.DEK
	for i := range key {
		key[i] = byte(0x40 + i)
	}
	var objectID [tenantsecrets.ObjectIDSize]byte
	for i := range objectID {
		objectID[i] = byte(0xA0 + i)
	}
	aead, aad, err := chunkAEAD(key, objectID)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		index, count uint64
		plain        string
	}{
		{0, 2, "the first chunk of a layer"},
		{1, 2, "the last chunk"},
		{0, 1, "a single chunk"},
	}
	var entries []chunkVector
	for _, c := range cases {
		plain := []byte(c.plain)
		sealed := aead.Seal(nil, chunkNonce(c.index, c.index == c.count-1), plain, aad)
		plainOpened, err := openChunk(aead, aad, sealed, c.index, c.count)
		if err != nil || string(plainOpened) != c.plain {
			t.Fatalf("index %d: the chunk does not open in Go: %v", c.index, err)
		}
		entries = append(entries, chunkVector{
			Key:       hex.EncodeToString(key[:]),
			ObjectID:  hex.EncodeToString(objectID[:]),
			Index:     c.index,
			Count:     c.count,
			Plaintext: hex.EncodeToString(plain),
			Sealed:    hex.EncodeToString(sealed),
		})
	}
	data, err := json.MarshalIndent(map[string]any{"entries": entries}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	vector := filepath.Join("..", "..", "..", "provider-agent", "crates", "agent-core", "testdata", "sealed-chunk-vectors.json")
	if os.Getenv("OPENINFRA_REGENERATE_SEALED_CHUNK_VECTORS") == "1" {
		if err := os.WriteFile(vector, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vector)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	if string(want) != string(data) {
		t.Fatal("the sealed-chunk vectors differ from what the Go writer seals; regenerate them")
	}
}

// The object vector: a whole small object sealed by sealObject (one chunk, padded to 64 KiB),
// opened by the Agent's ObjectOpener (object_seal tests). The same key and object id as above.
func TestSealedObjectVector(t *testing.T) {
	var key tenantsecrets.DEK
	for i := range key {
		key[i] = byte(0x40 + i)
	}
	var objectID [tenantsecrets.ObjectIDSize]byte
	for i := range objectID {
		objectID[i] = byte(0xA0 + i)
	}
	plain := []byte("a small layer, sealed by the tenant's writer")
	var blob bytes.Buffer
	if _, _, err := sealObject(&blob, bytes.NewReader(plain), key, objectID); err != nil {
		t.Fatal(err)
	}
	vector := filepath.Join("..", "..", "..", "provider-agent", "crates", "agent-core", "testdata", "sealed-object-vector.bin")
	if os.Getenv("OPENINFRA_REGENERATE_SEALED_CHUNK_VECTORS") == "1" {
		if err := os.WriteFile(vector, blob.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vector)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	if !bytes.Equal(want, blob.Bytes()) {
		t.Fatal("the object vector differs from what the Go writer seals; regenerate it")
	}
}
