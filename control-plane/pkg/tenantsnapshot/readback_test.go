package tenantsnapshot

import (
	"bytes"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// readbackFixture seals a stream under one DEK and returns what a provider would return: the
// summary and the chunks it holds, plus the order the tenant signed.
type readbackFixture struct {
	key     *compositesig.PrivateKey
	order   Order
	dek     [32]byte
	summary SummaryV1
	chunks  map[uint32][]byte
}

func newReadbackFixture(t *testing.T) readbackFixture {
	t.Helper()
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	order := Order{
		ChainGenesis:    [32]byte{1},
		LeaseID:         4,
		VolumeID:        [32]byte{2},
		SnapshotID:      [32]byte{3},
		Sequence:        1,
		Consistency:     ConsistencyCrash,
		TenantPublicKey: key.PublicKey(),
	}
	dek := [32]byte{9}
	stream := make([]byte, 3*BlockSize+100)
	for i := range stream {
		stream[i] = byte(i % 251)
	}
	chunks := map[uint32][]byte{}
	sum, err := NewSealer(dek, order.SnapshotID).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		chunks[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return readbackFixture{
		key:   key,
		order: order,
		dek:   dek,
		summary: SummaryV1{
			SnapshotID:    order.SnapshotID,
			ChainGenesis:  order.ChainGenesis,
			LeaseID:       order.LeaseID,
			OrderSequence: order.Sequence,
			VolumeID:      order.VolumeID,
			StreamLen:     sum.StreamLen,
			ContentRoot:   sum.ContentRoot,
			PassSalt:      sum.PassSalt,
			Consistency:   order.Consistency,
			Chunks:        sum.Chunks,
		},
		chunks: chunks,
	}
}

func (f readbackFixture) fetch(i uint32) ([]byte, error) {
	return append([]byte(nil), f.chunks[i]...), nil
}

// A summary that reads back under the order is signed as a manifest the tenant's key verifies.
func TestBuildManifestReadsBackEveryChunkBeforeItSigns(t *testing.T) {
	f := newReadbackFixture(t)
	m, man, sig, err := BuildManifest(f.order, f.key, f.dek, f.summary, [32]byte{7}, 500, f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if m.CreatedAtBlock != 500 || m.CommitSalt != ([32]byte{7}) {
		t.Fatalf("the tenant's values were not used: %+v", m)
	}
	if err := VerifyManifest(m.TenantKeyID, m.TenantPub, m.ChainGenesis, m.SnapshotID, man, sig); err != nil {
		t.Fatalf("the signature does not verify: %v", err)
	}
}

// A summary that does not match the tenant's order, in any identity or consistency field, or under
// another key, is refused before any chunk is read.
func TestBuildManifestRefusesASummaryThatDoesNotMatchTheOrder(t *testing.T) {
	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(f *readbackFixture){
		"lease":       func(f *readbackFixture) { f.summary.LeaseID++ },
		"sequence":    func(f *readbackFixture) { f.summary.OrderSequence++ },
		"volume":      func(f *readbackFixture) { f.summary.VolumeID[0] ^= 1 },
		"consistency": func(f *readbackFixture) { f.summary.Consistency = ConsistencyQuiesced },
		"key":         func(f *readbackFixture) { f.key = other },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newReadbackFixture(t)
			mutate(&f)
			if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, [32]byte{}, 500, f.fetch); !errors.Is(err, ErrSummaryOrder) {
				t.Fatalf("accepted a summary that does not match the order: %v", err)
			}
		})
	}
}

// A chunk that does not read back is refused, and no manifest is signed: a flipped byte, a missing
// chunk, a wrong root and a wrong DEK each fail with their own error.
func TestBuildManifestRefusesAChunkThatDoesNotReadBack(t *testing.T) {
	f := newReadbackFixture(t)
	flipped := func(i uint32) ([]byte, error) {
		b := append([]byte(nil), f.chunks[i]...)
		b[0] ^= 1
		return b, nil
	}
	missing := func(uint32) ([]byte, error) { return nil, nil }

	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, [32]byte{}, 500, flipped); !errors.Is(err, ErrChunkDigest) {
		t.Fatalf("a flipped byte was accepted: %v", err)
	}
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, [32]byte{}, 500, missing); !errors.Is(err, ErrChunkMissing) {
		t.Fatalf("a missing chunk was accepted: %v", err)
	}
	wrongRoot := f.summary
	wrongRoot.ContentRoot[0] ^= 1
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, wrongRoot, [32]byte{}, 500, f.fetch); !errors.Is(err, ErrContentRoot) {
		t.Fatalf("a wrong root was accepted: %v", err)
	}
	wrongDEK := f.dek
	wrongDEK[0] ^= 1
	if _, _, _, err := BuildManifest(f.order, f.key, wrongDEK, f.summary, [32]byte{}, 500, f.fetch); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("a wrong DEK was accepted: %v", err)
	}
}
