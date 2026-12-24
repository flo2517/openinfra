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
	payload := make([]byte, 3*BlockSize+100)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	return newReadbackFixtureWith(t, archiveOf(t, []Entry{
		{Path: RootPath, Kind: KindDir, Mode: 0o755},
		{Path: "data", Kind: KindFile, Mode: 0o644, Data: payload},
	}))
}

// archiveOf writes entries as an archive stream, the way the volume is archived.
func archiveOf(t *testing.T, entries []Entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteArchiveV1(&buf, entries); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// newReadbackFixtureWith seals stream as the tenant's volume under the order and key a test uses.
func newReadbackFixtureWith(t *testing.T, stream []byte) readbackFixture {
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
	m, man, sig, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if m.CreatedAtBlock != 500 || m.CommitSalt == ([32]byte{}) {
		t.Fatalf("the finalized height or the commit salt is wrong: %+v", m)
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
			if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, f.fetch); !errors.Is(err, ErrSummaryOrder) {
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

	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, flipped); !errors.Is(err, ErrChunkDigest) {
		t.Fatalf("a flipped byte was accepted: %v", err)
	}
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, missing); !errors.Is(err, ErrChunkMissing) {
		t.Fatalf("a missing chunk was accepted: %v", err)
	}
	wrongRoot := f.summary
	wrongRoot.ContentRoot[0] ^= 1
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, wrongRoot, 500, 1<<40, f.fetch); !errors.Is(err, ErrContentRoot) {
		t.Fatalf("a wrong root was accepted: %v", err)
	}
	wrongDEK := f.dek
	wrongDEK[0] ^= 1
	if _, _, _, err := BuildManifest(f.order, f.key, wrongDEK, f.summary, 500, 1<<40, f.fetch); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("a wrong DEK was accepted: %v", err)
	}
}

// A stream that is not an archive is refused: restore could never read it, so it is not signed.
func TestBuildManifestRefusesAStreamThatIsNotAnArchive(t *testing.T) {
	f := newReadbackFixtureWith(t, []byte("not an archive: restore could never read this"))
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, f.fetch); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("a stream that is not an archive was signed: %v", err)
	}
}

// An entry restore refuses, a setuid file, is refused before the manifest is signed.
func TestBuildManifestRefusesAnEntryThatRestoreWouldRefuse(t *testing.T) {
	f := newReadbackFixtureWith(t, archiveOf(t, []Entry{
		{Path: RootPath, Kind: KindDir, Mode: 0o755},
		{Path: "suid", Kind: KindFile, Mode: 0o4755, Data: []byte("x")},
	}))
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, f.fetch); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("a setuid entry was signed: %v", err)
	}
}

// The chunk list is what was checked and signed, even when fetch changes the caller's copy of it.
func TestBuildManifestSignsTheChunkListItChecked(t *testing.T) {
	f := newReadbackFixture(t)
	want := f.summary.Chunks[0].CiphertextDigest
	sum := f.summary
	fetch := func(i uint32) ([]byte, error) {
		b, err := f.fetch(i)
		sum.Chunks[0].CiphertextDigest[0] ^= 1
		return b, err
	}
	m, _, _, err := BuildManifest(f.order, f.key, f.dek, sum, 500, 1<<40, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if m.Chunks[0].CiphertextDigest != want {
		t.Fatal("the signed chunk digest is the one fetch changed, not the one that was checked")
	}
}

// A finalized height of 0 is not a height the tenant can sign; it is refused.
func TestBuildManifestRefusesAFinalizedHeightOfZero(t *testing.T) {
	f := newReadbackFixture(t)
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 0, 1<<40, f.fetch); !errors.Is(err, ErrNoFinalizedHead) {
		t.Fatalf("a finalized height of 0 was signed: %v", err)
	}
}

// The commit salt is drawn for each manifest, never supplied or left at zero.
func TestBuildManifestDrawsAFreshCommitSalt(t *testing.T) {
	f := newReadbackFixture(t)
	a, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	b, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, 1<<40, f.fetch)
	if err != nil {
		t.Fatal(err)
	}
	if a.CommitSalt == ([32]byte{}) || a.CommitSalt == b.CommitSalt {
		t.Fatal("the commit salt must be drawn fresh for each manifest")
	}
}

// A summary that names a stream longer than the caller's maximum is refused before any chunk is fetched.
func TestBuildManifestRefusesAStreamLongerThanTheCallerAllows(t *testing.T) {
	f := newReadbackFixture(t)
	fetches := 0
	counting := func(i uint32) ([]byte, error) {
		fetches++
		return f.fetch(i)
	}
	if _, _, _, err := BuildManifest(f.order, f.key, f.dek, f.summary, 500, f.summary.StreamLen-1, counting); !errors.Is(err, ErrStreamTooLarge) {
		t.Fatalf("a longer stream was accepted: %v", err)
	}
	if fetches != 0 {
		t.Fatalf("%d chunks were fetched for a stream that was refused", fetches)
	}
}
