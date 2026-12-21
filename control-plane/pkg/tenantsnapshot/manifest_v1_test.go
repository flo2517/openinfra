package tenantsnapshot

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

type sealedFixture struct {
	stream   []byte
	store    map[uint32][]byte
	manifest []byte
	sig      []byte
	anchor   Anchor
}

func buildFixture(t *testing.T) sealedFixture {
	t.Helper()
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	stream := make([]byte, 260*BlockSize+17)
	if _, err := rand.Read(stream); err != nil {
		t.Fatal(err)
	}
	var dek, id, genesis, commit [32]byte
	rand.Read(dek[:])
	rand.Read(id[:])
	rand.Read(genesis[:])
	rand.Read(commit[:])
	store := map[uint32][]byte{}
	sum, err := NewSealer(dek, id).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		store[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	m := ManifestV1{
		SnapshotID:     id,
		ChainGenesis:   genesis,
		TenantKeyID:    key.ShortID(),
		TenantPub:      key.PublicKey(),
		StreamLen:      sum.StreamLen,
		ContentRoot:    sum.ContentRoot,
		PassSalt:       sum.PassSalt,
		CommitSalt:     commit,
		CreatedAtBlock: 42,
		Consistency:    ConsistencyCrash,
		Chunks:         sum.Chunks,
	}
	man, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignManifest(key, genesis, id, man)
	if err != nil {
		t.Fatal(err)
	}
	return sealedFixture{
		stream: stream, store: store, manifest: man, sig: sig,
		anchor: Anchor{TenantKeyID: m.TenantKeyID, TenantPub: m.TenantPub, ChainGenesis: genesis, SnapshotID: id, DEK: dek},
	}
}

func (f sealedFixture) fetch(i uint32) ([]byte, error) { return f.store[i], nil }

func TestManifestEncodeDecodeRoundTrip(t *testing.T) {
	f := buildFixture(t)
	m, err := DecodeManifestV1(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	again, err := m.Encode()
	if err != nil || !bytes.Equal(again, f.manifest) {
		t.Fatalf("re-encode differs: %v", err)
	}
	if len(m.Chunks) != 2 {
		t.Fatalf("chunks %d", len(m.Chunks))
	}
}

// M1: the summary is decoded from the signed bytes and the restore is exact.
func TestOpenSnapshotHappyPath(t *testing.T) {
	f := buildFixture(t)
	var out bytes.Buffer
	if err := OpenSnapshot(f.anchor, f.manifest, f.sig, f.fetch, &out); err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(out.Bytes(), f.stream) {
		t.Fatal("restored stream differs")
	}
}

func TestOpenSnapshotRefusesAlteredManifest(t *testing.T) {
	f := buildFixture(t)
	bad := append([]byte(nil), f.manifest...)
	bad[len(bad)-1] ^= 1 // last digest byte: changes the chunk digest, so the signature fails
	if err := OpenSnapshot(f.anchor, bad, f.sig, f.fetch, &bytes.Buffer{}); !errors.Is(err, ErrManifestSig) {
		t.Fatalf("altered manifest: want ErrManifestSig, got %v", err)
	}
}

func TestOpenSnapshotRefusesAnchorMismatch(t *testing.T) {
	f := buildFixture(t)
	a := f.anchor
	a.SnapshotID[0] ^= 1
	if err := OpenSnapshot(a, f.manifest, f.sig, f.fetch, &bytes.Buffer{}); err == nil {
		t.Fatal("other snapshot id accepted")
	}
	b := f.anchor
	b.TenantKeyID[0] ^= 1
	if err := OpenSnapshot(b, f.manifest, f.sig, f.fetch, &bytes.Buffer{}); !errors.Is(err, ErrKeyID) {
		t.Fatalf("other tenant key: want ErrKeyID, got %v", err)
	}
}

func TestDecodeRefusesNonCanonicalBytes(t *testing.T) {
	f := buildFixture(t)
	mutate := func(name string, off int, v byte) {
		t.Helper()
		b := append([]byte(nil), f.manifest...)
		b[off] = v
		if _, err := DecodeManifestV1(b); !errors.Is(err, ErrManifestEncoding) && !errors.Is(err, ErrStreamLen) {
			t.Fatalf("%s: want refusal, got %v", name, err)
		}
	}
	mutate("magic", 0, 'X')
	mutate("format", 8, 2)
	// consistency is followed by the reserved byte, which must be zero.
	reservedOff := 8 + 2 + 32*3 + 2 + len(f.anchor.TenantPub) + 1 + 4 + 8 + 32 + 32 + 32 + 8 + 1
	mutate("reserved", reservedOff, 1)
	mutate("consistency", reservedOff-1, 9)
	if _, err := DecodeManifestV1(append(append([]byte(nil), f.manifest...), 0)); !errors.Is(err, ErrManifestEncoding) {
		t.Fatalf("trailing byte: want ErrManifestEncoding, got %v", err)
	}
	if _, err := DecodeManifestV1(f.manifest[:len(f.manifest)-1]); err == nil {
		t.Fatal("truncated manifest accepted")
	}
}

func TestEncodeRefusesChunkIndexGap(t *testing.T) {
	f := buildFixture(t)
	m, err := DecodeManifestV1(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	m.Chunks[1].Index = 5
	if _, err := m.Encode(); !errors.Is(err, ErrManifestEncoding) {
		t.Fatalf("want ErrManifestEncoding, got %v", err)
	}
}
