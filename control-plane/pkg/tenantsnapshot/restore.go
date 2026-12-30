package tenantsnapshot

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

var (
	ErrRestoreTargetNotEmpty = errors.New("tenantsnapshot: restore target is not an empty directory")
	ErrRestoreMismatch       = errors.New("tenantsnapshot: restored tree does not re-archive to the content root")
)

// RestoreStream extracts a verified ARCHIVE_V1 stream into dst, an empty,
// caller-created staging directory that no workload may mount. It implements
// the extraction conditions of the security review (ADR-057 §5):
//
//   - the stream is parsed by the reader rules and its content root is checked
//     before anything is written;
//   - all writes go through os.Root, so no path resolves outside dst, and no
//     write goes through a symlink;
//   - links are created last, after every file and directory, so nothing is
//     written under a link;
//   - owner is applied before mode, and times last, deepest entries first, so
//     an ancestor's mode never blocks a later step;
//   - setuid and setgid modes are refused, and the record count is bounded,
//     both before any write. dst should sit under a directory that only the
//     restoring user can enter, and dst should be mounted nosuid,nodev
//     (review E1); that is a deployment rule, not something this package enforces;
//   - after extraction the tree is re-archived and its content root compared
//     with wantRoot. Only a match counts as restored.
//
// Restoring the owner requires the privilege to chown; without it the call
// fails. Callers must treat dst as unusable until RestoreStream returns nil.
func RestoreStream(stream []byte, dst string, wantRoot [32]byte) error {
	entries, err := ParseArchiveV1(stream)
	if err != nil {
		return err
	}
	if err := checkRestorable(entries); err != nil {
		return err
	}
	if ContentRootOf(stream) != wantRoot {
		return ErrContentRoot
	}
	if err := requireEmptyDir(dst); err != nil {
		return err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()

	// Pass 1: directories (private mode until the metadata pass) and files, in
	// stream order. Parents always come earlier (checked by ParseArchiveV1).
	for _, e := range entries[1:] {
		switch e.Kind {
		case KindDir:
			if err := root.Mkdir(e.Path, 0o700); err != nil {
				return err
			}
		case KindFile:
			if err := writeFile(root, e.Path, e.Data); err != nil {
				return err
			}
		}
	}
	// Pass 2: links, last. Nothing is written under a link afterwards.
	for _, e := range entries[1:] {
		if e.Kind == KindSymlink {
			if err := root.Symlink(string(e.Data), e.Path); err != nil {
				return err
			}
		}
	}
	// Pass 3: metadata, deepest first, root last. Owner before mode, then times.
	for i := len(entries) - 1; i >= 0; i-- {
		if err := applyMetadata(root, dst, entries[i]); err != nil {
			return err
		}
	}

	// The re-archive is the only proof that the tree is the snapshot.
	re, err := ScanDirectory(dst)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := WriteArchiveV1(&buf, re); err != nil {
		return err
	}
	if ContentRootOf(buf.Bytes()) != wantRoot {
		return ErrRestoreMismatch
	}
	return nil
}

func requireEmptyDir(dst string) error {
	info, err := os.Lstat(dst)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return ErrRestoreTargetNotEmpty
	}
	names, err := os.ReadDir(dst)
	if err != nil {
		return err
	}
	if len(names) != 0 {
		return ErrRestoreTargetNotEmpty
	}
	return nil
}

func writeFile(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, bytes.NewReader(data)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func applyMetadata(root *os.Root, dst string, e Entry) error {
	name := e.Path
	mtime := time.Unix(e.MTime, 0)
	if e.Kind == KindSymlink {
		// Owner and times of a link; neither follows it. Path-based is safe
		// here: every parent of the link is a real directory created above.
		if err := root.Lchown(name, int(e.UID), int(e.GID)); err != nil {
			return err
		}
		return unix.Lutimes(filepath.Join(dst, name), []unix.Timeval{
			unix.NsecToTimeval(mtime.UnixNano()),
			unix.NsecToTimeval(mtime.UnixNano()),
		})
	}
	if err := root.Lchown(name, int(e.UID), int(e.GID)); err != nil {
		return fmt.Errorf("owner of %q: %w", name, err)
	}
	if err := root.Chmod(name, os.FileMode(e.Mode)&os.ModePerm|specialBits(e.Mode)); err != nil {
		return fmt.Errorf("mode of %q: %w", name, err)
	}
	if err := root.Chtimes(name, mtime, mtime); err != nil {
		return fmt.Errorf("times of %q: %w", name, err)
	}
	return nil
}

func specialBits(mode uint32) os.FileMode {
	var m os.FileMode
	if mode&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if mode&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if mode&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

// checkRestorable refuses what restore refuses, before anything is written. A setuid or setgid file
// would be a privilege on the host. Such a snapshot is refused, not stripped, because the
// mode is hashed. BuildManifest uses the same check, so a backup that cannot be restored is not signed.
func checkRestorable(entries []Entry) error {
	for _, e := range entries {
		if e.Mode&0o6000 != 0 {
			return fmt.Errorf("%w: setuid or setgid at %q", ErrBadRecord, e.Path)
		}
	}
	return nil
}
