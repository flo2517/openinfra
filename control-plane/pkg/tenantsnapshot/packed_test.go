package tenantsnapshot

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

func TestPackedRoundTripAcrossObjects(t *testing.T) {
	// 70 chunks: one full packed object of 63 chunks, and a second of 7.
	stream := make([]byte, 70*BlocksPerChunk*BlockSize)
	if _, err := rand.Read(stream); err != nil {
		t.Fatal(err)
	}
	var dek, id [32]byte
	rand.Read(dek[:])
	rand.Read(id[:])
	store := map[uint32][]byte{}
	sum, err := NewSealer(dek, id).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		store[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Chunks) != 70 {
		t.Fatalf("chunks %d", len(sum.Chunks))
	}
	objs := map[string][]byte{}
	put := func(_ context.Context, name string, src io.Reader) error {
		var b bytes.Buffer
		if _, err := b.ReadFrom(src); err != nil {
			return err
		}
		objs[name] = b.Bytes()
		return nil
	}
	man := []byte("manifest for packing test")
	sig := []byte("sig")
	if err := UploadSnapshotPacked(context.Background(), put, id, man, sig,
		func(i uint32) ([]byte, error) { return store[i], nil }, sum.Chunks); err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2+2 {
		t.Fatalf("objects %d, want 2 packed plus manifest and signature", len(objs))
	}
	get := func(_ context.Context, name string) ([]byte, error) {
		v, ok := objs[name]
		if !ok {
			return nil, errors.New("not found")
		}
		return v, nil
	}
	_, _, fetch, err := DownloadSnapshotPacked(context.Background(), get, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []uint32{0, 62, 63, 69} {
		got, err := fetch(i)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, store[i]) {
			t.Fatalf("chunk %d differs", i)
		}
	}
}
