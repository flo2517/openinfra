package tenantobjects

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/tenantsecrets"
)

type brokenSink struct{ writes int }

func (b *brokenSink) Write([]byte) (int, error) {
	b.writes++
	return 0, errors.New("disk full")
}

func TestGetRange(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	// The last of the five leaves holds the last 64 bytes.
	plain := pattern(4 * LeafSize)
	if _, err := f.store.Put(ctx, "o", bytes.NewReader(plain), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	object, err := f.store.Stat("o")
	if err != nil {
		t.Fatal(err)
	}
	size := uint64(len(plain))
	for _, c := range [][2]uint64{
		{0, 1}, {0, plainChunk}, {plainChunk - 1, 2}, {plainChunk, plainChunk}, {5, 2 * LeafSize},
		{size - 1, 1}, {0, size},
	} {
		var out bytes.Buffer
		failed, err := f.store.GetRange(ctx, object, c[0], c[1], &out)
		if err != nil || len(failed) != 0 || !bytes.Equal(out.Bytes(), plain[c[0]:c[0]+c[1]]) {
			t.Fatalf("%v: %d bytes, %v, %v", c, out.Len(), failed, err)
		}
	}
	for _, c := range [][2]uint64{{0, 0}, {size, 1}, {0, size + 1}, {1, size}, {1, ^uint64(0)}} {
		if _, err := f.store.GetRange(ctx, object, c[0], c[1], &bytes.Buffer{}); !errors.Is(err, ErrRange) {
			t.Fatalf("%v: %v", c, err)
		}
	}

	// A holder that serves other bytes is passed over, and only what is
	// verified reaches the output.
	holders := object.Holders
	f.node(holders[0]).set(func() { f.node(holders[0]).damage = true })
	var out bytes.Buffer
	failed, err := f.store.GetRange(ctx, object, 4*plainChunk-10, 20, &out)
	if err != nil || len(failed) != 1 || !bytes.Equal(out.Bytes(), plain[4*plainChunk-10:][:20]) {
		t.Fatalf("damaged: %d bytes, %v, %v", out.Len(), failed, err)
	}
	for _, holder := range holders[1:] {
		f.node(holder).set(func() { f.node(holder).damage = true })
	}
	out.Reset()
	if _, err := f.store.GetRange(ctx, object, size-1, 1, &out); !errors.Is(err, ErrUnavailable) || out.Len() != 0 {
		t.Fatalf("no sound holder: %d bytes, %v", out.Len(), err)
	}

	// The output failing is not a node failing.
	sink := &brokenSink{}
	if failed, err := f.store.GetRange(ctx, object, 0, 1, sink); err == nil || errors.Is(err, ErrUnavailable) ||
		sink.writes != 1 || len(failed) != 0 {
		t.Fatalf("broken output: %d writes, %v, %v", sink.writes, failed, err)
	}

	if _, err := f.store.Put(ctx, "o", bytes.NewReader([]byte("new")), f.addresses(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.GetRange(ctx, object, 0, 1, &bytes.Buffer{}); !errors.Is(err, ErrObjectChanged) {
		t.Fatal(err)
	}
}

func TestSealLocal(t *testing.T) {
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, minPadded, plainChunk, plainChunk + 1, 3 * LeafSize} {
		plain := pattern(size)
		var sealedData, back bytes.Buffer
		sealed, err := SealLocal(root, &sealedData, bytes.NewReader(plain))
		if err != nil || sealed.Size != uint64(size) || uint64(sealedData.Len()) != SealedSize(uint64(size)) {
			t.Fatalf("%d: %d sealed bytes, %v", size, sealedData.Len(), err)
		}
		if err := OpenLocal(root, &back, bytes.NewReader(sealedData.Bytes()), sealed); err != nil ||
			!bytes.Equal(back.Bytes(), plain) {
			t.Fatalf("%d: %v", size, err)
		}
		damaged := bytes.Clone(sealedData.Bytes())
		damaged[len(damaged)-1] ^= 1
		for _, data := range [][]byte{damaged, sealedData.Bytes()[:sealedData.Len()-1]} {
			if err := OpenLocal(root, &bytes.Buffer{}, bytes.NewReader(data), sealed); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("%d: %v", size, err)
			}
		}
	}
}
