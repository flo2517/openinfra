package tenantsnapshot

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ownEntries(extra ...Entry) []Entry {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	base := []Entry{
		{Path: RootPath, Kind: KindDir, Mode: 0o751, UID: uid, GID: gid, MTime: 1_700_000_000},
	}
	for i := range extra {
		extra[i].UID, extra[i].GID = uid, gid
		if extra[i].MTime == 0 {
			extra[i].MTime = 1_700_000_100
		}
	}
	return append(base, extra...)
}

func streamOf(t *testing.T, entries []Entry) ([]byte, [32]byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteArchiveV1(&buf, entries); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), ContentRootOf(buf.Bytes())
}

func freshTarget(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "staging")
}

func TestRestoreRoundTripPreservesTree(t *testing.T) {
	entries := ownEntries(
		Entry{Path: "a.txt", Kind: KindFile, Mode: 0o640, Data: []byte("alpha")},
		Entry{Path: "d", Kind: KindDir, Mode: 0o755},
		Entry{Path: "d/b.bin", Kind: KindFile, Mode: 0o755, Data: bytes.Repeat([]byte{7}, 9000)},
		Entry{Path: "d/l", Kind: KindSymlink, Mode: 0o777, Data: []byte("b.bin")},
	)
	stream, root := streamOf(t, entries)
	dst := freshTarget(t)
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RestoreStream(stream, dst, root); err != nil {
		t.Fatalf("restore: %v", err)
	}
	got, err := ScanDirectory(dst)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(entries) {
		t.Fatalf("restored %d records, want %d", len(got), len(entries))
	}
	st, err := os.Stat(filepath.Join(dst, "d", "b.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", st.Mode())
	}
	if st.ModTime().Unix() != 1_700_000_100 {
		t.Fatalf("mtime %v", st.ModTime())
	}
	if !st.ModTime().Equal(time.Unix(1_700_000_100, 0)) {
		t.Fatal("mtime differs")
	}
}

func TestRestoreRefusesWrongRootBeforeWriting(t *testing.T) {
	stream, root := streamOf(t, ownEntries(Entry{Path: "a", Kind: KindFile, Mode: 0o600, Data: []byte("x")}))
	root[0] ^= 1
	dst := freshTarget(t)
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RestoreStream(stream, dst, root); !errors.Is(err, ErrContentRoot) {
		t.Fatalf("want ErrContentRoot, got %v", err)
	}
	names, _ := os.ReadDir(dst)
	if len(names) != 0 {
		t.Fatal("something was written before the root check")
	}
}

func TestRestoreRefusesNonEmptyTarget(t *testing.T) {
	stream, root := streamOf(t, ownEntries())
	dst := freshTarget(t)
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "old"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreStream(stream, dst, root); !errors.Is(err, ErrRestoreTargetNotEmpty) {
		t.Fatalf("want ErrRestoreTargetNotEmpty, got %v", err)
	}
}

// ADR-057 §5 / security review N3: two links that each pass the lexical rule
// combine to point outside the volume. Restore must not write through them and
// must not create anything outside dst.
func TestRestoreNeverWritesThroughLinks(t *testing.T) {
	parent := t.TempDir()
	dst := filepath.Join(parent, "staging")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	stream, root := streamOf(t, ownEntries(
		Entry{Path: "s", Kind: KindDir, Mode: 0o755},
		Entry{Path: "s/ln", Kind: KindSymlink, Mode: 0o777, Data: []byte("up/../secret")},
		Entry{Path: "s/up", Kind: KindSymlink, Mode: 0o777, Data: []byte("..")},
	))
	if err := RestoreStream(stream, dst, root); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "secret")); !os.IsNotExist(err) {
		t.Fatal("restore created a file outside the target")
	}
}

// A record whose parent is a link, or a file, is refused by the reader rules
// before anything is written.
func TestRestoreRefusesChildUnderLink(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteArchiveV1(&buf, ownEntries(
		Entry{Path: "s", Kind: KindSymlink, Mode: 0o777, Data: []byte(".")},
	)); err != nil {
		t.Fatal(err)
	}
	// Hand-craft a child under the link: the writer refuses it, so build the
	// stream from a valid one and append a record with the link as parent.
	bad := append([]byte(nil), buf.Bytes()[:buf.Len()-2]...)
	child := []byte{3, 0, 's', '/', 'x'}
	child = append(child, make([]byte, 29)...)
	child[5] = byte(KindFile)
	bad = append(bad, child...)
	bad = append(bad, 0, 0)
	dst := freshTarget(t)
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RestoreStream(bad, dst, ContentRootOf(bad)); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("want ErrBadRecord, got %v", err)
	}
	names, _ := os.ReadDir(dst)
	if len(names) != 0 {
		t.Fatal("something was written for a refused stream")
	}
}

// Review E1: a setuid file is refused before any write.
func TestRestoreRefusesSetuid(t *testing.T) {
	stream, root := streamOf(t, ownEntries(Entry{Path: "s", Kind: KindFile, Mode: 0o4755, Data: []byte("x")}))
	dst := freshTarget(t)
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RestoreStream(stream, dst, root); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("want ErrBadRecord, got %v", err)
	}
	names, _ := os.ReadDir(dst)
	if len(names) != 0 {
		t.Fatal("something was written for a setuid snapshot")
	}
}
