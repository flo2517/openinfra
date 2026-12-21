package tenantsnapshot

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func writeTree(t *testing.T, root string, order []string) {
	t.Helper()
	for _, name := range order {
		p := filepath.Join(root, name)
		switch name {
		case "etc", "data", "data/sub":
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		case "link":
			if err := os.Symlink("data/sub/x.bin", p); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.WriteFile(p, []byte("content of "+name), 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func fixedTime(t *testing.T, root string) {
	t.Helper()
	tm := time.Unix(1_700_000_000, 0)
	_ = filepath.Walk(root, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(p, tm, tm)
	})
}

func archive(t *testing.T, root string) []byte {
	t.Helper()
	entries, err := ScanDirectory(root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var buf bytes.Buffer
	if err := WriteArchiveV1(&buf, entries); err != nil {
		t.Fatalf("archive: %v", err)
	}
	return buf.Bytes()
}

// Acceptance (ADR-057 §7 test 1): the same tree, built in another order on
// another directory, yields the same stream and content root.
func TestArchiveIsDeterministicAcrossBuildOrder(t *testing.T) {
	names := []string{"etc", "data", "data/sub", "data/sub/x.bin", "a.txt", "link", "zeta"}
	a, b := t.TempDir(), t.TempDir()
	writeTree(t, a, names)
	// Different creation order: directories first, files in another order.
	writeTree(t, b, []string{"etc", "data", "data/sub", "zeta", "link", "a.txt", "data/sub/x.bin"})
	for _, d := range []string{a, b} {
		fixedTime(t, d)
		if err := os.Chmod(filepath.Join(d, "a.txt"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	sa, sb := archive(t, a), archive(t, b)
	if !bytes.Equal(sa, sb) {
		t.Fatal("streams differ for the same tree")
	}
	if ContentRootOf(sa) != ContentRootOf(sb) {
		t.Fatal("content roots differ")
	}
}

func TestArchiveRefusesHardLink(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, []string{"data", "data/sub", "data/sub/x.bin"})
	if err := os.Link(filepath.Join(d, "data/sub/x.bin"), filepath.Join(d, "copy.bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanDirectory(d); !errors.Is(err, ErrUnsupportedEntry) {
		t.Fatalf("want ErrUnsupportedEntry, got %v", err)
	}
}

func TestArchiveRefusesFifo(t *testing.T) {
	d := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(d, "pipe"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if _, err := ScanDirectory(d); !errors.Is(err, ErrUnsupportedEntry) {
		t.Fatalf("want ErrUnsupportedEntry, got %v", err)
	}
}

func TestArchiveRefusesEscapingSymlink(t *testing.T) {
	for _, target := range []string{"/etc/passwd", "../outside", "data/../../x"} {
		d := t.TempDir()
		if err := os.Symlink(target, filepath.Join(d, "ln")); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanDirectory(d); !errors.Is(err, ErrOutsideVolume) {
			t.Fatalf("target %q: want ErrOutsideVolume, got %v", target, err)
		}
	}
}

func TestWriteRejectsBadPaths(t *testing.T) {
	for _, p := range []string{"/abs", "a/../b", "a//b", "a\\b", "", "./x"} {
		err := WriteArchiveV1(&bytes.Buffer{}, []Entry{{Path: p, Kind: KindFile}})
		if !errors.Is(err, ErrPathRejected) {
			t.Fatalf("path %q: want ErrPathRejected, got %v", p, err)
		}
	}
}

func TestWriteRequiresSortedEntries(t *testing.T) {
	err := WriteArchiveV1(&bytes.Buffer{}, []Entry{{Path: "b", Kind: KindFile}, {Path: "a", Kind: KindFile}})
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("want ErrPathRejected for unsorted input, got %v", err)
	}
}

func randKey(t *testing.T) ([32]byte, [32]byte) {
	t.Helper()
	var k, id [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	return k, id
}

// Acceptance (ADR-057 §7): a snapshot round-trips, and the content root of the
// restored stream equals the one of the source.
func TestSealOpenRoundTripMultiChunk(t *testing.T) {
	// > 256 blocks so that at least two chunks exist.
	stream := make([]byte, 300*BlockSize+123)
	if _, err := rand.Read(stream); err != nil {
		t.Fatal(err)
	}
	key, id := randKey(t)
	store := map[uint32][]byte{}
	sum, err := NewSealer(key, id).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		store[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Chunks) != 2 || sum.StreamLen != uint64(len(stream)) {
		t.Fatalf("chunks=%d len=%d", len(sum.Chunks), sum.StreamLen)
	}
	if sum.ContentRoot != ContentRootOf(stream) {
		t.Fatal("seal content root differs from plaintext content root")
	}
	var out bytes.Buffer
	err = NewSealer(key, id).Open(sum, func(i uint32) ([]byte, error) { return store[i], nil }, &out)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(out.Bytes(), stream) {
		t.Fatal("restored stream differs")
	}
}

func TestOpenDetectsTamperingAndWrongContext(t *testing.T) {
	stream := []byte("volume bytes that must not change in transit")
	key, id := randKey(t)
	store := map[uint32][]byte{}
	sum, err := NewSealer(key, id).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		store[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(i uint32) ([]byte, error) { return store[i], nil }

	// Flip one ciphertext bit: the chunk digest catches it first.
	store[0][10] ^= 1
	if err := NewSealer(key, id).Open(sum, fetch, &bytes.Buffer{}); !errors.Is(err, ErrChunkDigest) {
		t.Fatalf("tampered chunk: want ErrChunkDigest, got %v", err)
	}
	store[0][10] ^= 1

	// Same ciphertext, digest fixed up in the summary: AEAD must reject it.
	bad := sum
	bad.Chunks = append([]ChunkInfo(nil), sum.Chunks...)
	bad.Chunks[0].CiphertextDigest = sha256Of(store[0])
	bad.Chunks[0].CiphertextLen = uint64(len(store[0]))
	store[0][3] ^= 1
	bad.Chunks[0].CiphertextDigest = sha256Of(store[0])
	if err := NewSealer(key, id).Open(bad, fetch, &bytes.Buffer{}); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("forged digest: want ErrBlockAuth, got %v", err)
	}
	store[0][3] ^= 1

	// A different snapshot ID binds the AAD: the block must not open.
	other := id
	other[0] ^= 1
	if err := NewSealer(key, other).Open(sum, fetch, &bytes.Buffer{}); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("wrong snapshot id: want ErrBlockAuth, got %v", err)
	}

	// A wrong key fails the same way.
	wrong := key
	wrong[0] ^= 1
	if err := NewSealer(wrong, id).Open(sum, fetch, &bytes.Buffer{}); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("wrong key: want ErrBlockAuth, got %v", err)
	}

	// A wrong content root is refused even when every block authenticates.
	badRoot := sum
	badRoot.ContentRoot[0] ^= 1
	if err := NewSealer(key, id).Open(badRoot, fetch, &bytes.Buffer{}); !errors.Is(err, ErrContentRoot) {
		t.Fatalf("wrong root: want ErrContentRoot, got %v", err)
	}
}

// Regression vector: pins the byte layout and hash domains so another
// implementation (Rust Agent, a second provider) can check its output.
func TestContentRootVector(t *testing.T) {
	stream := []byte("openinfra-snapshot-vector-v1")
	got := hex.EncodeToString(func() []byte { r := ContentRootOf(stream); return r[:] }())
	const want = "099bf974f3f24ceb22f66f7059d9a397ffe7f290e25275a0a7017eb2f2d6b230"
	if got != want {
		t.Fatalf("content root %s, want %s", got, want)
	}
}

func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }
