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

func mkTree(t *testing.T, root string, order []string) {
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

func fixTimes(t *testing.T, root string) {
	t.Helper()
	tm := time.Unix(1_700_000_000, 0)
	if err := filepath.Walk(root, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(p, tm, tm)
	}); err != nil {
		t.Fatal(err)
	}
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

func TestArchiveIsDeterministicAcrossBuildOrder(t *testing.T) {
	names := []string{"etc", "data", "data/sub", "data/sub/x.bin", "a.txt", "link", "zeta"}
	a, b := t.TempDir(), t.TempDir()
	mkTree(t, a, names)
	mkTree(t, b, []string{"etc", "data", "data/sub", "zeta", "link", "a.txt", "data/sub/x.bin"})
	for _, d := range []string{a, b} {
		fixTimes(t, d)
		if err := os.Chmod(d, 0o750); err != nil {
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

// The root record keeps the volume root's own mode and owner (Amendment 1 §A).
func TestRootRecordCarriesRootMode(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := ScanDirectory(d)
	if err != nil {
		t.Fatal(err)
	}
	if entries[0].Path != RootPath || entries[0].Mode != 0o700 {
		t.Fatalf("root record %+v", entries[0])
	}
}

func TestScanRefusesRootThatIsNotDirectory(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln := filepath.Join(d, "ln")
	if err := os.Symlink(d, ln); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{f, ln} {
		if _, err := ScanDirectory(root); !errors.Is(err, ErrRootNotDir) {
			t.Fatalf("root %s: want ErrRootNotDir, got %v", filepath.Base(root), err)
		}
	}
}

func TestScanRefusesHardLink(t *testing.T) {
	d := t.TempDir()
	mkTree(t, d, []string{"data", "data/sub", "data/sub/x.bin"})
	if err := os.Link(filepath.Join(d, "data/sub/x.bin"), filepath.Join(d, "copy.bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanDirectory(d); !errors.Is(err, ErrUnsupportedEntry) {
		t.Fatalf("want ErrUnsupportedEntry, got %v", err)
	}
}

func TestScanRefusesFifo(t *testing.T) {
	d := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(d, "pipe"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if _, err := ScanDirectory(d); !errors.Is(err, ErrUnsupportedEntry) {
		t.Fatalf("want ErrUnsupportedEntry, got %v", err)
	}
}

func TestScanRefusesExtendedAttributes(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setxattr(f, "user.test", []byte("v"), 0); err != nil {
		t.Skipf("xattr not supported here: %v", err)
	}
	if _, err := ScanDirectory(d); !errors.Is(err, ErrUnsupportedEntry) {
		t.Fatalf("want ErrUnsupportedEntry, got %v", err)
	}
}

func TestScanRefusesNonUTF8Name(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, string([]byte{0xff, 'a'})), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanDirectory(d); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("want ErrPathRejected, got %v", err)
	}
}

func TestScanRefusesEscapingSymlink(t *testing.T) {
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

// Writer rules of Amendment 1 §A: each case must be refused, with no output
// that a reader would accept.
func TestWriterRefusesRuleViolations(t *testing.T) {
	root := Entry{Path: RootPath, Kind: KindDir, Mode: 0o755}
	file := func(p string) Entry { return Entry{Path: p, Kind: KindFile, Mode: 0o644, Data: []byte("x")} }
	dir := func(p string) Entry { return Entry{Path: p, Kind: KindDir, Mode: 0o755} }
	link := func(p, target string) Entry {
		return Entry{Path: p, Kind: KindSymlink, Mode: 0o777, Data: []byte(target)}
	}
	cases := map[string][]Entry{
		"no root":           {file("a")},
		"root is a file":    {{Path: RootPath, Kind: KindFile, Mode: 0o644}},
		"root carries data": {{Path: RootPath, Kind: KindDir, Mode: 0o755, Data: []byte("x")}},
		"root repeated":     {root, dir(RootPath)},
		"unsorted":          {root, file("b"), file("a")},
		"duplicate":         {root, file("a"), file("a")},
		"unknown kind":      {root, {Path: "a", Kind: 9, Mode: 0o644}},
		"kind zero":         {root, {Path: "a", Kind: 0, Mode: 0o644}},
		"mode above 7777":   {root, {Path: "a", Kind: KindFile, Mode: 0x10000}},
		"dir with data":     {root, {Path: "d", Kind: KindDir, Mode: 0o755, Data: []byte("x")}},
		"child under file":  {root, file("a"), file("a/b")},
		"child under link":  {root, link("l", "x"), file("l/b")},
		"missing parent":    {root, file("d/a")},
		"absolute link":     {root, link("l", "/etc/passwd")},
		"escaping link":     {root, link("d/l", "../../x")},
		"empty link":        {root, link("l", "")},
		"backslash":         {root, file("a\\b")},
		"NUL in name":       {root, file("a\x00b")},
		"non-UTF-8 name":    {root, file(string([]byte{0xff}))},
		"dot segment":       {root, file("a/./b")},
		"leading slash":     {root, file("/a")},
		"empty path":        {root, {Path: "", Kind: KindFile, Mode: 0o644}},
	}
	for name, entries := range cases {
		if err := WriteArchiveV1(&bytes.Buffer{}, entries); err == nil {
			t.Errorf("%s: writer accepted it", name)
		}
	}
}

// Reader rules: a stream that the writer could not produce is refused, and a
// round trip returns the same entries.
func TestParseRoundTripAndRefusals(t *testing.T) {
	entries := []Entry{
		{Path: RootPath, Kind: KindDir, Mode: 0o700, UID: 1000, GID: 1000, MTime: 1},
		{Path: "a", Kind: KindFile, Mode: 0o640, Data: []byte("hello")},
		{Path: "d", Kind: KindDir, Mode: 0o755},
		{Path: "d/l", Kind: KindSymlink, Mode: 0o777, Data: []byte("../a")},
	}
	var buf bytes.Buffer
	if err := WriteArchiveV1(&buf, entries); err != nil {
		t.Fatal(err)
	}
	stream := buf.Bytes()
	got, err := ParseArchiveV1(stream)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got) != len(entries) || got[0].Mode != 0o700 || string(got[1].Data) != "hello" || got[1].UID != 0 {
		t.Fatalf("round trip differs: %+v", got)
	}
	if _, err := ParseArchiveV1(append(append([]byte(nil), stream...), 0)); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("trailing byte: want ErrBadRecord, got %v", err)
	}
	if _, err := ParseArchiveV1(stream[:len(stream)-1]); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("truncated: want ErrBadRecord, got %v", err)
	}
	if _, err := ParseArchiveV1([]byte{0, 0}); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("no root: want ErrBadRecord, got %v", err)
	}
}

func randomArr(t *testing.T) [32]byte {
	t.Helper()
	var a [32]byte
	if _, err := rand.Read(a[:]); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSealOpenRoundTripMultiChunk(t *testing.T) {
	stream := make([]byte, 300*BlockSize+123) // 301 blocks: two chunks, odd count
	if _, err := rand.Read(stream); err != nil {
		t.Fatal(err)
	}
	dek, id := randomArr(t), randomArr(t)
	store := map[uint32][]byte{}
	sum, err := NewSealer(dek, id).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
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
	fetch := func(i uint32) ([]byte, error) { return store[i], nil }
	if err := NewOpener(dek, id).Open(sum, fetch, &out); err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(out.Bytes(), stream) {
		t.Fatal("restored stream differs")
	}
}

// Amendment 1 §C: one DEK and snapshot ID encrypt one pass. A second pass is
// refused, and two passes get different block keys through pass_salt.
func TestSealerIsSingleUse(t *testing.T) {
	dek, id := randomArr(t), randomArr(t)
	s := NewSealer(dek, id)
	sum1, err := s.Seal(bytes.NewReader([]byte("first pass")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Seal(bytes.NewReader([]byte("second pass")), nil); !errors.Is(err, ErrSealerUsed) {
		t.Fatalf("second pass: want ErrSealerUsed, got %v", err)
	}
	sum2, err := NewSealer(dek, id).Seal(bytes.NewReader([]byte("first pass")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum1.PassSalt == sum2.PassSalt {
		t.Fatal("two passes share a pass salt")
	}
}

func TestOpenDetectsTamperingAndWrongContext(t *testing.T) {
	stream := []byte("volume bytes that must not change in transit")
	dek, id := randomArr(t), randomArr(t)
	store := map[uint32][]byte{}
	sum, err := NewSealer(dek, id).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		store[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(i uint32) ([]byte, error) { return store[i], nil }

	store[0][10] ^= 1
	if err := NewOpener(dek, id).Open(sum, fetch, &bytes.Buffer{}); !errors.Is(err, ErrChunkDigest) {
		t.Fatalf("tampered chunk: want ErrChunkDigest, got %v", err)
	}
	store[0][10] ^= 1

	// Digest fixed up in the summary: the AEAD must still reject it.
	forged := sum
	forged.Chunks = append([]ChunkInfo(nil), sum.Chunks...)
	store[0][3] ^= 1
	forged.Chunks[0].CiphertextDigest = sha256.Sum256(store[0])
	if err := NewOpener(dek, id).Open(forged, fetch, &bytes.Buffer{}); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("forged digest: want ErrBlockAuth, got %v", err)
	}
	store[0][3] ^= 1

	other := id
	other[0] ^= 1
	if err := NewOpener(dek, other).Open(sum, fetch, &bytes.Buffer{}); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("wrong snapshot id: want ErrBlockAuth, got %v", err)
	}
	wrong := dek
	wrong[0] ^= 1
	if err := NewOpener(wrong, id).Open(sum, fetch, &bytes.Buffer{}); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("wrong DEK: want ErrBlockAuth, got %v", err)
	}
	salt := sum
	salt.PassSalt[0] ^= 1
	if err := NewOpener(dek, id).Open(salt, fetch, &bytes.Buffer{}); !errors.Is(err, ErrBlockAuth) {
		t.Fatalf("wrong pass salt: want ErrBlockAuth, got %v", err)
	}
	badRoot := sum
	badRoot.ContentRoot[0] ^= 1
	if err := NewOpener(dek, id).Open(badRoot, fetch, &bytes.Buffer{}); !errors.Is(err, ErrContentRoot) {
		t.Fatalf("wrong root: want ErrContentRoot, got %v", err)
	}
}

// Amendment 1 §C: chunks are cut canonically; a summary that moves blocks
// between chunks is refused before any decryption.
func TestOpenRefusesNonCanonicalChunkCut(t *testing.T) {
	stream := make([]byte, 300*BlockSize)
	dek, id := randomArr(t), randomArr(t)
	store := map[uint32][]byte{}
	sum, err := NewSealer(dek, id).Seal(bytes.NewReader(stream), func(c ChunkInfo, ct []byte) error {
		store[c.Index] = append([]byte(nil), ct...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cut := sum
	cut.Chunks = []ChunkInfo{
		{Index: 0, CiphertextLen: 10 * sealedBlockLen, CiphertextDigest: sha256.Sum256(store[0][:10*sealedBlockLen])},
		{Index: 1, CiphertextLen: 290 * sealedBlockLen, CiphertextDigest: sha256.Sum256(store[0][10*sealedBlockLen:])},
	}
	fetch := func(i uint32) ([]byte, error) { return store[0][:0], nil }
	if err := NewOpener(dek, id).Open(cut, fetch, &bytes.Buffer{}); !errors.Is(err, ErrChunkLen) {
		t.Fatalf("non-canonical cut: want ErrChunkLen, got %v", err)
	}
}

func TestOpenRefusesStreamLengthOutOfRange(t *testing.T) {
	dek, id := randomArr(t), randomArr(t)
	for _, n := range []uint64{0, MaxStreamLen + 1, 1 << 63, ^uint64(0), ^uint64(0) - 4094} {
		sum := Summary{StreamLen: n}
		if err := NewOpener(dek, id).Open(sum, func(uint32) ([]byte, error) { return nil, nil }, &bytes.Buffer{}); !errors.Is(err, ErrStreamLen) {
			t.Fatalf("length %d: want ErrStreamLen, got %v", n, err)
		}
	}
}

// Amendment 1 §E: pinned vectors. Another implementation must reproduce them.
func vectorStream(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	entries := []Entry{
		{Path: RootPath, Kind: KindDir, Mode: 0o750, UID: 1000, GID: 1000, MTime: 1_700_000_000},
		{Path: "a.txt", Kind: KindFile, Mode: 0o640, UID: 1000, GID: 1000, MTime: 1_700_000_001, Data: []byte("alpha")},
		{Path: "d", Kind: KindDir, Mode: 0o755, UID: 0, GID: 0, MTime: 1_700_000_002},
		{Path: "d/l", Kind: KindSymlink, Mode: 0o777, UID: 0, GID: 0, MTime: 1_700_000_003, Data: []byte("../a.txt")},
	}
	if err := WriteArchiveV1(&buf, entries); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestVectors(t *testing.T) {
	hx := func(b []byte) string { return hex.EncodeToString(b) }
	pattern := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i % 251)
		}
		return b
	}
	stream := vectorStream(t)
	root := ContentRootOf(stream)
	fill := func(b byte) [32]byte {
		var a [32]byte
		for i := range a {
			a[i] = b
		}
		return a
	}
	fixedDEK := fill(0x11)
	fixedID := fill(0x22)
	fixedSalt := fill(0x33)
	aead, err := blockAEAD(fixedDEK, fixedID, fixedSalt)
	if err != nil {
		t.Fatal(err)
	}
	block := pattern(BlockSize)
	sealed := aead.Seal(nil, nonceFor(0), block, blockAAD(fixedID, 0))
	got := map[string]string{
		"content root, text":           hx(func() []byte { r := ContentRootOf([]byte("openinfra-snapshot-vector-v1")); return r[:] }()),
		"content root, exact 4096":     hx(func() []byte { r := ContentRootOf(pattern(BlockSize)); return r[:] }()),
		"content root, odd (3 blocks)": hx(func() []byte { r := ContentRootOf(pattern(2*BlockSize + 5)); return r[:] }()),
		"record stream, small tree":    hx(stream),
		"content root, small tree":     hx(root[:]),
		"sealed block 0 digest":        hx(func() []byte { d := sha256.Sum256(sealed); return d[:] }()),
	}
	for k, v := range got {
		t.Logf("VECTOR %s = %s", k, v)
	}
	want := map[string]string{
		"content root, text":           vecContentRootText,
		"content root, exact 4096":     vecContentRoot4096,
		"content root, odd (3 blocks)": vecContentRootOdd,
		"record stream, small tree":    vecRecordStream,
		"content root, small tree":     vecContentRootTree,
		"sealed block 0 digest":        vecSealedBlock,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}
}

const (
	vecContentRootText = "099bf974f3f24ceb22f66f7059d9a397ffe7f290e25275a0a7017eb2f2d6b230"
	vecContentRoot4096 = "72ffecfaabe36e3e1204a0931a447b63e261d3158092111d95c52f951c360a1b"
	vecContentRootOdd  = "7ad926b6951261d0921958cf438fb03b9def29792663a8cc219825fd242f3063"
	vecRecordStream    = "01002e02e8010000e8030000e803000000f153650000000000000000000000000500612e74787401a0010000e8030000e803000001f15365000000000500000000000000616c70686101006402ed010000000000000000000002f153650000000000000000000000000300642f6c03ff010000000000000000000003f153650000000008000000000000002e2e2f612e7478740000"
	vecContentRootTree = "198792b166fec067e119e7d2b60c707cc0c8618d8027c105e86291690e3fab4a"
	vecSealedBlock     = "cfa3ba22a2ff4d4ed5571e6ba86543d16d7ba3791989ad8abbdbaf8d78462a09"
)
