package tenantsnapshot

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// BenchmarkSeal measures one pass of the snapshot layer: leaf hashing and
// per-block AEAD over a 64 MiB stream.
func BenchmarkSeal(b *testing.B) {
	stream := make([]byte, 64<<20)
	_, _ = rand.Read(stream)
	var dek, id [32]byte
	b.SetBytes(int64(len(stream)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := NewSealer(dek, id).Seal(bytes.NewReader(stream), nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkStorageLayerEmulated approximates the storage client's second
// encryption of the same bytes: one AEAD pass over 1 MiB chunks plus a digest
// per chunk. The real client has its own format; this gives the order of
// magnitude only.
func BenchmarkStorageLayerEmulated(b *testing.B) {
	data := make([]byte, 64<<20)
	_, _ = rand.Read(data)
	var key [32]byte
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	const chunk = 1 << 20
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for off := 0; off < len(data); off += chunk {
			ct := aead.Seal(nil, nonce, data[off:off+chunk], nil)
			_ = sha256.Sum256(ct)
		}
	}
}
