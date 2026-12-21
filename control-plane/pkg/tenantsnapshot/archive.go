// Package tenantsnapshot implements the portable snapshot format of ADR-057 §3
// (ARCHIVE_V1 serialization, content root, per-pass block encryption, chunk
// digests) and the manifest signature of §3.3.
//
// It is tenant-side code: it holds no authority and needs no Control Plane,
// chain or storage node. The byte layout is fixed by Amendment 1 of ADR-057;
// any change to it is a format change and bumps the format version.
//
// Restore treats the stream as hostile input (ADR-057 §5). This package
// verifies it and never writes it to a filesystem; extraction is a later slice
// with its own conditions.
package tenantsnapshot

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Kind of an archived entry.
type Kind uint8

const (
	KindFile    Kind = 1
	KindDir     Kind = 2
	KindSymlink Kind = 3
)

// RootPath is the path of the volume root record. It is always the first
// record of a stream, so the root's mode and owner are preserved.
const RootPath = "."

// Limits of ARCHIVE_V1 (Amendment 1). Readers and writers enforce the same ones.
const (
	MaxPathLen     = 4096
	MaxLinkLen     = 4096
	maxModeBits    = 0o7777
	maxRecordBytes = 1 << 40
	// MaxEntries bounds the records of one snapshot: restore allocates one
	// inode per record, so the count is checked before any write (review E2).
	MaxEntries = 1 << 20
)

// Entry is one record of the volume tree. Data is the file content for
// KindFile and the link text for KindSymlink; it is empty for KindDir.
type Entry struct {
	Path  string // "." for the root, else slash-separated relative path
	Kind  Kind
	Mode  uint32 // permission bits and setuid/setgid/sticky only (0o7777)
	UID   uint32
	GID   uint32
	MTime int64 // seconds
	Data  []byte
}

var (
	ErrUnsupportedEntry = errors.New("tenantsnapshot: unsupported entry (hard link, device, fifo, socket or xattr)")
	ErrPathRejected     = errors.New("tenantsnapshot: path rejected")
	ErrOutsideVolume    = errors.New("tenantsnapshot: symlink resolves outside the volume")
	ErrBadRecord        = errors.New("tenantsnapshot: malformed archive record")
	ErrRootNotDir       = errors.New("tenantsnapshot: volume root is not a real directory")
)

// ScanDirectory returns the entries of the tree at root, root first, then the
// rest sorted by byte-wise path. It never follows symlinks and fails closed on
// anything ARCHIVE_V1 refuses. It walks by path, so it is correct only for a
// volume that nothing else writes while it runs (ADR-057 §6 consistency rules).
func ScanDirectory(root string) ([]Entry, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrRootNotDir
	}
	rootEntry, err := entryOf(root, RootPath, info)
	if err != nil {
		return nil, err
	}
	out := []Entry{rootEntry}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		e, err := entryOf(p, rel, info)
		if err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out[1:], func(i, j int) bool { return out[1+i].Path < out[1+j].Path })
	return out, nil
}

func entryOf(p, rel string, info fs.FileInfo) (Entry, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return Entry{}, fmt.Errorf("%w: %s: no unix stat", ErrUnsupportedEntry, rel)
	}
	if err := validatePath(rel); err != nil && rel != RootPath {
		return Entry{}, err
	}
	if n, err := xattrCount(p); err != nil {
		return Entry{}, err
	} else if n > 0 {
		return Entry{}, fmt.Errorf("%w: extended attributes at %s", ErrUnsupportedEntry, rel)
	}
	e := Entry{
		Path:  rel,
		Mode:  uint32(info.Mode().Perm()) | sBits(info.Mode()),
		UID:   st.Uid,
		GID:   st.Gid,
		MTime: info.ModTime().Unix(),
	}
	switch m := info.Mode(); {
	case m.IsDir():
		e.Kind = KindDir
	case m.IsRegular():
		if st.Nlink > 1 {
			return Entry{}, fmt.Errorf("%w: hard link at %s", ErrUnsupportedEntry, rel)
		}
		e.Kind = KindFile
		data, err := os.ReadFile(p)
		if err != nil {
			return Entry{}, err
		}
		e.Data = data
	case m&fs.ModeSymlink != 0:
		target, err := os.Readlink(p)
		if err != nil {
			return Entry{}, err
		}
		if !linkStaysInside(rel, target) {
			return Entry{}, fmt.Errorf("%w: %s", ErrOutsideVolume, rel)
		}
		e.Kind = KindSymlink
		e.Data = []byte(target)
	default:
		return Entry{}, fmt.Errorf("%w: %s (%s)", ErrUnsupportedEntry, rel, m.Type())
	}
	return e, nil
}

// xattrCount returns the number of extended attributes of p, without following links.
func xattrCount(p string) (int, error) {
	n, err := unix.Llistxattr(p, nil)
	if err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENODATA) {
			return 0, nil
		}
		return 0, err
	}
	return n, nil
}

func sBits(m fs.FileMode) uint32 {
	var b uint32
	if m&fs.ModeSetuid != 0 {
		b |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		b |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		b |= 0o1000
	}
	return b
}

// linkStaysInside reports whether a symlink at rel with text target stays
// inside the volume. This is a lexical check only; extraction must not rely on
// it (ADR-057 §5, Amendment 1 notes).
func linkStaysInside(rel, target string) bool {
	if target == "" || len(target) > MaxLinkLen || strings.HasPrefix(target, "/") || !utf8.ValidString(target) || strings.IndexByte(target, 0) >= 0 {
		return false
	}
	joined := path.Join(path.Dir(rel), target)
	return joined != ".." && !strings.HasPrefix(joined, "../") && !strings.HasPrefix(joined, "/")
}

// checkEntries enforces the writer and reader rules of Amendment 1 §A. The
// first entry is the root, every other path is strictly increasing, every
// parent is an earlier directory, and every field is in range.
func checkEntries(entries []Entry) error {
	if len(entries) == 0 || entries[0].Path != RootPath {
		return fmt.Errorf("%w: first record must be the root %q", ErrBadRecord, RootPath)
	}
	dirs := map[string]bool{}
	for i, e := range entries {
		if e.Kind != KindFile && e.Kind != KindDir && e.Kind != KindSymlink {
			return fmt.Errorf("%w: kind %d at %q", ErrBadRecord, e.Kind, e.Path)
		}
		if e.Mode&^maxModeBits != 0 {
			return fmt.Errorf("%w: mode %#o at %q", ErrBadRecord, e.Mode, e.Path)
		}
		if e.Kind == KindDir && len(e.Data) != 0 {
			return fmt.Errorf("%w: directory %q carries data", ErrBadRecord, e.Path)
		}
		if uint64(len(e.Data)) > maxRecordBytes {
			return fmt.Errorf("%w: record %q too large", ErrBadRecord, e.Path)
		}
		if i == 0 {
			if e.Kind != KindDir {
				return fmt.Errorf("%w: root must be a directory", ErrBadRecord)
			}
			dirs[RootPath] = true
			continue
		}
		if e.Path == RootPath {
			return fmt.Errorf("%w: root repeated", ErrBadRecord)
		}
		if err := validatePath(e.Path); err != nil {
			return err
		}
		if i > 1 && entries[i-1].Path >= e.Path {
			return fmt.Errorf("%w: paths not strictly increasing at %q", ErrBadRecord, e.Path)
		}
		if !dirs[path.Dir(e.Path)] {
			return fmt.Errorf("%w: parent of %q is not an earlier directory", ErrBadRecord, e.Path)
		}
		switch e.Kind {
		case KindDir:
			dirs[e.Path] = true
		case KindSymlink:
			if e.Mode != 0o777 {
				return fmt.Errorf("%w: link %q mode must be 0777", ErrBadRecord, e.Path)
			}
			if len(e.Data) == 0 || !linkStaysInside(e.Path, string(e.Data)) {
				return fmt.Errorf("%w: link %q", ErrOutsideVolume, e.Path)
			}
		}
	}
	return nil
}

// WriteArchiveV1 writes the ARCHIVE_V1 record stream for entries (see
// checkEntries for the rules). Record layout, little-endian integers:
//
//	u16 pathLen | path | u8 kind | u32 mode | u32 uid | u32 gid | i64 mtime | u64 dataLen | data
//
// The stream ends with a record whose pathLen is 0. An empty stream is not
// possible: the root record is always present.
func WriteArchiveV1(w io.Writer, entries []Entry) error {
	if err := checkEntries(entries); err != nil {
		return err
	}
	for _, e := range entries {
		var hdr [2]byte
		binary.LittleEndian.PutUint16(hdr[:], uint16(len(e.Path)))
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := io.WriteString(w, e.Path); err != nil {
			return err
		}
		var fixed [29]byte
		fixed[0] = byte(e.Kind)
		binary.LittleEndian.PutUint32(fixed[1:], e.Mode)
		binary.LittleEndian.PutUint32(fixed[5:], e.UID)
		binary.LittleEndian.PutUint32(fixed[9:], e.GID)
		binary.LittleEndian.PutUint64(fixed[13:], uint64(e.MTime))
		binary.LittleEndian.PutUint64(fixed[21:], uint64(len(e.Data)))
		if _, err := w.Write(fixed[:]); err != nil {
			return err
		}
		if _, err := w.Write(e.Data); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte{0, 0})
	return err
}

// ParseArchiveV1 decodes a complete ARCHIVE_V1 stream and enforces every reader
// rule: field ranges, record order, parents, and no byte after the end record.
func ParseArchiveV1(stream []byte) ([]Entry, error) {
	var out []Entry
	off := 0
	need := func(n int) error {
		if n < 0 || len(stream)-off < n {
			return fmt.Errorf("%w: truncated at offset %d", ErrBadRecord, off)
		}
		return nil
	}
	for {
		if len(out) >= MaxEntries {
			return nil, fmt.Errorf("%w: more than %d records", ErrBadRecord, MaxEntries)
		}
		if err := need(2); err != nil {
			return nil, err
		}
		pl := int(binary.LittleEndian.Uint16(stream[off:]))
		off += 2
		if pl == 0 {
			break
		}
		if pl > MaxPathLen {
			return nil, fmt.Errorf("%w: path length %d", ErrBadRecord, pl)
		}
		if err := need(pl + 29); err != nil {
			return nil, err
		}
		var e Entry
		e.Path = string(stream[off : off+pl])
		off += pl
		e.Kind = Kind(stream[off])
		e.Mode = binary.LittleEndian.Uint32(stream[off+1:])
		e.UID = binary.LittleEndian.Uint32(stream[off+5:])
		e.GID = binary.LittleEndian.Uint32(stream[off+9:])
		e.MTime = int64(binary.LittleEndian.Uint64(stream[off+13:]))
		dl := binary.LittleEndian.Uint64(stream[off+21:])
		off += 29
		if dl > uint64(len(stream)-off) {
			return nil, fmt.Errorf("%w: data length %d exceeds stream", ErrBadRecord, dl)
		}
		e.Data = append([]byte(nil), stream[off:off+int(dl)]...)
		off += int(dl)
		out = append(out, e)
	}
	if off != len(stream) {
		return nil, fmt.Errorf("%w: %d bytes after the end record", ErrBadRecord, len(stream)-off)
	}
	if err := checkEntries(out); err != nil {
		return nil, err
	}
	return out, nil
}

// validatePath enforces Amendment 1 §A on a non-root path: UTF-8, no NUL, no
// backslash, relative, and no empty, "." or ".." segment.
func validatePath(p string) error {
	if p == "" || len(p) > MaxPathLen || !utf8.ValidString(p) || strings.IndexByte(p, 0) >= 0 ||
		strings.ContainsRune(p, '\\') || strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: %q", ErrPathRejected, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: %q", ErrPathRejected, p)
		}
	}
	return nil
}
