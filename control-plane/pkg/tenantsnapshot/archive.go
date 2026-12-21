// Package tenantsnapshot implements the portable snapshot format of ADR-057 §3
// (ARCHIVE_V1 serialization, content root, per-block AEAD, chunk digests).
//
// It is tenant-side code: it holds no authority and needs no Control Plane,
// chain or storage node. The byte layout of an ARCHIVE_V1 record is defined
// here (ADR-057 §3.1 fixes the rules, not the bytes); any change to it is a
// format change and must bump the format version.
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
)

// Kind of an archived entry.
type Kind uint8

const (
	KindFile    Kind = 1
	KindDir     Kind = 2
	KindSymlink Kind = 3
)

// Entry is one object of the volume tree. Data is the file content for
// KindFile and the link text for KindSymlink; it is empty for KindDir.
type Entry struct {
	Path  string // slash-separated, relative to the volume root, no leading "/"
	Kind  Kind
	Mode  uint32 // permission bits only (0o7777)
	UID   uint32
	GID   uint32
	MTime int64 // seconds
	Data  []byte
}

var (
	ErrUnsupportedEntry = errors.New("tenantsnapshot: unsupported entry (hard link, device, fifo, socket or xattr)")
	ErrPathRejected     = errors.New("tenantsnapshot: path rejected")
)

// ErrOutsideVolume is returned for a symlink whose text escapes the volume.
var ErrOutsideVolume = errors.New("tenantsnapshot: symlink resolves outside the volume")

// ScanDirectory walks root without following symlinks and returns its entries
// sorted by byte-wise path. It fails closed on anything ARCHIVE_V1 refuses.
func ScanDirectory(root string) ([]Entry, error) {
	var out []Entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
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
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%w: %s: no unix stat", ErrUnsupportedEntry, rel)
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
				return fmt.Errorf("%w: hard link at %s", ErrUnsupportedEntry, rel)
			}
			e.Kind = KindFile
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			e.Data = data
		case m&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if !linkStaysInside(rel, target) {
				return fmt.Errorf("%w: %s -> %s", ErrOutsideVolume, rel, target)
			}
			e.Kind = KindSymlink
			e.Data = []byte(target)
		default:
			return fmt.Errorf("%w: %s (%s)", ErrUnsupportedEntry, rel, m.Type())
		}
		out = append(out, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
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
// inside the volume. Absolute targets always escape.
func linkStaysInside(rel, target string) bool {
	if target == "" || strings.HasPrefix(target, "/") {
		return false
	}
	joined := path.Join(path.Dir(rel), target)
	return joined != ".." && !strings.HasPrefix(joined, "../")
}

// WriteArchiveV1 writes the ARCHIVE_V1 record stream for entries, which must be
// sorted by Path. Record layout (all integers little-endian):
//
//	u16 pathLen | path | u8 kind | u32 mode | u32 uid | u32 gid | i64 mtime | u64 dataLen | data
//
// The stream ends with a record whose pathLen is 0. Its presence makes the
// stream non-empty, so a stream always has at least one block.
func WriteArchiveV1(w io.Writer, entries []Entry) error {
	for i, e := range entries {
		if i > 0 && entries[i-1].Path >= e.Path {
			return fmt.Errorf("%w: entries not strictly sorted at %q", ErrPathRejected, e.Path)
		}
		if err := validatePath(e.Path); err != nil {
			return err
		}
		if len(e.Path) > 0xFFFF {
			return fmt.Errorf("%w: path too long", ErrPathRejected)
		}
		var hdr [2 + 1 + 4 + 4 + 4 + 8 + 8]byte
		binary.LittleEndian.PutUint16(hdr[0:], uint16(len(e.Path)))
		n := 2
		if _, err := w.Write(hdr[:n]); err != nil {
			return err
		}
		if _, err := io.WriteString(w, e.Path); err != nil {
			return err
		}
		hdr[0] = byte(e.Kind)
		binary.LittleEndian.PutUint32(hdr[1:], e.Mode)
		binary.LittleEndian.PutUint32(hdr[5:], e.UID)
		binary.LittleEndian.PutUint32(hdr[9:], e.GID)
		binary.LittleEndian.PutUint64(hdr[13:], uint64(e.MTime))
		binary.LittleEndian.PutUint64(hdr[21:], uint64(len(e.Data)))
		if _, err := w.Write(hdr[:29]); err != nil {
			return err
		}
		if _, err := w.Write(e.Data); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte{0, 0})
	return err
}

func validatePath(p string) error {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return fmt.Errorf("%w: %q", ErrPathRejected, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: %q", ErrPathRejected, p)
		}
	}
	return nil
}
