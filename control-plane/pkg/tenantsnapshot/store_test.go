package tenantsnapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// localStore is the fake storage client of these tests: an in-memory object
// map with the same Put and Get shape as the real client.
type localStore struct{ objs map[string][]byte }

func newLocalStore() *localStore { return &localStore{objs: map[string][]byte{}} }

func (s *localStore) put(_ context.Context, name string, src io.Reader) error {
	var b bytes.Buffer
	if _, err := b.ReadFrom(src); err != nil {
		return err
	}
	s.objs[name] = b.Bytes()
	return nil
}

func (s *localStore) get(_ context.Context, name string) ([]byte, error) {
	v, ok := s.objs[name]
	if !ok {
		return nil, fmt.Errorf("not found: %s", name)
	}
	return v, nil
}

// bridge returns the Rust archiver bridge named by OPENINFRA_ARCHIVE_TO_FILE,
// or skips the test. Build it with
// `cargo build -p agent-snapshot --bin archive-to-file` in provider-agent/.
func bridge(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("OPENINFRA_ARCHIVE_TO_FILE")
	if bin == "" {
		// In CI the bridge is mandatory: a skipped drill would report as a pass.
		if os.Getenv("OPENINFRA_REQUIRE_ARCHIVE_TO_FILE") == "1" {
			t.Fatal("OPENINFRA_ARCHIVE_TO_FILE is not set but the job requires the bridge")
		}
		t.Skip("OPENINFRA_ARCHIVE_TO_FILE not set")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("bridge: %v", err)
	}
	return bin
}

func rustArchive(t *testing.T, bin, dir string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "stream.bin")
	if msg, err := exec.Command(bin, dir, out).CombinedOutput(); err != nil {
		t.Fatalf("archive: %v\n%s", err, msg)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sampleTree(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(d, "data", "sub"), 0o750))
	must(os.WriteFile(filepath.Join(d, "a.txt"), []byte("alpha"), 0o640))
	must(os.WriteFile(filepath.Join(d, "data", "sub", "big.bin"), bytes.Repeat([]byte{0x5a}, 2*1<<20+777), 0o600))
	must(os.Symlink("data/sub/big.bin", filepath.Join(d, "link")))
	return d
}

type tenant struct {
	key    *compositesig.PrivateKey
	params CreateParams
}

func makeTenant(t *testing.T, id byte) tenant {
	t.Helper()
	k, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var genesis, snap, dek, commit [32]byte
	genesis[0], snap[0], dek[0], commit[0] = 1, id, 3, 4
	return tenant{key: k, params: CreateParams{Key: k, ChainGenesis: genesis, SnapshotID: snap, DEK: dek, CommitSalt: commit, Consistency: ConsistencyCrash}}
}

func (tn tenant) anchor() Anchor {
	return Anchor{TenantKeyID: tn.key.ShortID(), TenantPub: tn.key.PublicKey(), ChainGenesis: tn.params.ChainGenesis, SnapshotID: tn.params.SnapshotID, DEK: tn.params.DEK}
}

// Round trip: the stream comes from the Rust archiver, goes through the Go
// sealer and packed upload, is restored by the Go side, and the restored tree
// archives back to the same bytes from the Rust archiver.
func TestRoundTripRustArchiveToRestoreAndBack(t *testing.T) {
	bin := bridge(t)
	src := sampleTree(t)
	stream := rustArchive(t, bin, src)
	st := newLocalStore()
	tn := makeTenant(t, 9)
	if _, err := Create(context.Background(), newTestVault(t), st.put, tn.params, stream); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := Verify(context.Background(), st.get, tn.anchor()); err != nil {
		t.Fatalf("verify: %v", err)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Restore(context.Background(), st.get, tn.anchor(), dst); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// The restored tree must archive back to the same stream.
	if again := rustArchive(t, bin, dst); !bytes.Equal(again, stream) {
		t.Fatal("restored tree differs from the source")
	}
}

func TestFailsOnMissingChunk(t *testing.T) {
	bin := bridge(t)
	stream := rustArchive(t, bin, sampleTree(t))
	st := newLocalStore()
	tn := makeTenant(t, 9)
	if _, err := Create(context.Background(), newTestVault(t), st.put, tn.params, stream); err != nil {
		t.Fatal(err)
	}
	delete(st.objs, PackedObjectName(tn.params.SnapshotID, 0))
	if err := Verify(context.Background(), st.get, tn.anchor()); err == nil {
		t.Fatal("missing object accepted")
	}
}

func TestFailsOnSwappedChunk(t *testing.T) {
	// A file of three full chunks, so two chunks can be swapped in one object.
	data := make([]byte, 3*ChunkCiphertextSize)
	for i := range data {
		data[i] = byte(i * 7)
	}
	var buf bytes.Buffer
	if err := WriteArchiveV1(&buf, []Entry{
		{Path: RootPath, Kind: KindDir, Mode: 0o755},
		{Path: "big.bin", Kind: KindFile, Mode: 0o644, Data: data},
	}); err != nil {
		t.Fatal(err)
	}
	st := newLocalStore()
	tn := makeTenant(t, 9)
	m, err := Create(context.Background(), newTestVault(t), st.put, tn.params, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Chunks) < 2 {
		t.Fatalf("need two chunks, have %d", len(m.Chunks))
	}
	obj := st.objs[PackedObjectName(tn.params.SnapshotID, 0)]
	a := append([]byte(nil), obj[:ChunkCiphertextSize]...)
	copy(obj[:ChunkCiphertextSize], obj[ChunkCiphertextSize:2*ChunkCiphertextSize])
	copy(obj[ChunkCiphertextSize:2*ChunkCiphertextSize], a)
	err = Verify(context.Background(), st.get, tn.anchor())
	if !errors.Is(err, ErrChunkDigest) {
		t.Fatalf("swapped chunks: want ErrChunkDigest, got %v", err)
	}
}

func TestFailsOnManifestFromAnotherTenant(t *testing.T) {
	bin := bridge(t)
	stream := rustArchive(t, bin, sampleTree(t))
	st := newLocalStore()
	alice := makeTenant(t, 9)
	if _, err := Create(context.Background(), newTestVault(t), st.put, alice.params, stream); err != nil {
		t.Fatal(err)
	}
	bob := makeTenant(t, 9) // same snapshot ID, other key
	if err := Verify(context.Background(), st.get, bob.anchor()); err == nil {
		t.Fatal("another tenant's manifest accepted")
	}
}
