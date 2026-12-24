package queuestore

import (
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// memFS is an in-memory file layer that models what a power loss keeps.
//
//   - Each file has durable content (what the last Sync made durable) and
//     current content (what the running process sees). Writes and truncates
//     after the last Sync are pending.
//   - Each directory entry (a created or removed name) is durable only after
//     SyncDir on its parent.
//   - Crash keeps a random subset of the pending operations, applied in their
//     original order, and a random subset of the non-durable name changes. So
//     the store must survive any of those outcomes.
//   - budget counts mutating operations; when it reaches zero the next one
//     panics with crashSignal, before it takes effect. That places a crash at
//     every file-operation boundary the store reaches.
//
// Not modelled: reordering of pending writes that overlap (only subsets are
// kept, in order), torn sector writes within one WriteAt, and crashes during
// Crash itself.
type memFS struct {
	files        map[string]*memFile
	gone         map[string]*memFile // removed names, kept for a possible restore
	dirs         map[string]bool
	durableNames map[string]bool
	budget       int // mutating ops left before a crash; <0 means never
}

type crashSignal struct{}

type memFile struct {
	durable []byte
	cur     []byte
	pending []memOp
}

type memOp struct {
	trunc bool
	off   int64
	data  []byte
	size  int64
}

func newMemFS() *memFS {
	return &memFS{files: map[string]*memFile{}, gone: map[string]*memFile{},
		dirs: map[string]bool{"/": true}, durableNames: map[string]bool{}, budget: -1}
}

func (m *memFS) tick() {
	if m.budget == 0 {
		panic(crashSignal{})
	}
	if m.budget > 0 {
		m.budget--
	}
}

func pathErr(op, name string, err error) error {
	return &fs.PathError{Op: op, Path: name, Err: err}
}

func (m *memFS) OpenFile(name string, flag int, _ fs.FileMode) (fsFile, error) {
	name = filepath.Clean(name)
	f, ok := m.files[name]
	if ok {
		if flag&os.O_EXCL != 0 && flag&os.O_CREATE != 0 {
			return nil, pathErr("open", name, os.ErrExist)
		}
		return &memHandle{m: m, f: f}, nil
	}
	if flag&os.O_CREATE == 0 {
		return nil, pathErr("open", name, os.ErrNotExist)
	}
	if !m.dirs[filepath.Dir(name)] {
		return nil, pathErr("open", name, os.ErrNotExist)
	}
	m.tick()
	f = &memFile{}
	m.files[name] = f
	return &memHandle{m: m, f: f}, nil
}

func (m *memFS) Remove(name string) error {
	name = filepath.Clean(name)
	f, ok := m.files[name]
	if !ok {
		return pathErr("remove", name, os.ErrNotExist)
	}
	m.tick()
	delete(m.files, name)
	m.gone[name] = f
	return nil
}

func (m *memFS) MkdirAll(path string, _ fs.FileMode) error {
	path = filepath.Clean(path)
	for d := path; ; d = filepath.Dir(d) {
		if !m.dirs[d] {
			m.tick()
			m.dirs[d] = true
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	return nil
}

func (m *memFS) ReadDir(name string) ([]fs.DirEntry, error) {
	name = filepath.Clean(name)
	if !m.dirs[name] {
		return nil, pathErr("readdir", name, os.ErrNotExist)
	}
	var out []fs.DirEntry
	for p, f := range m.files {
		if filepath.Dir(p) == name {
			out = append(out, memEntry{name: filepath.Base(p), size: int64(len(f.cur))})
		}
	}
	for d := range m.dirs {
		if d != name && filepath.Dir(d) == name {
			out = append(out, memEntry{name: filepath.Base(d), dir: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (m *memFS) ReadFile(name string) ([]byte, error) {
	f, ok := m.files[filepath.Clean(name)]
	if !ok {
		return nil, pathErr("open", name, os.ErrNotExist)
	}
	return append([]byte(nil), f.cur...), nil
}

func (m *memFS) Stat(name string) (fs.FileInfo, error) {
	name = filepath.Clean(name)
	if f, ok := m.files[name]; ok {
		return memInfo{name: filepath.Base(name), size: int64(len(f.cur))}, nil
	}
	if m.dirs[name] {
		return memInfo{name: filepath.Base(name), dir: true}, nil
	}
	return nil, pathErr("stat", name, os.ErrNotExist)
}

func (m *memFS) SyncDir(dir string) error {
	dir = filepath.Clean(dir)
	if !m.dirs[dir] {
		return pathErr("sync", dir, os.ErrNotExist)
	}
	m.tick()
	for p := range m.files {
		if filepath.Dir(p) == dir {
			m.durableNames[p] = true
		}
	}
	for p := range m.durableNames {
		if filepath.Dir(p) == dir {
			if _, ok := m.files[p]; !ok {
				delete(m.durableNames, p)
			}
		}
	}
	return nil
}

// Crash simulates a power loss: keep a random subset of pending operations per
// file and of non-durable name changes, then make the survivors durable.
func (m *memFS) Crash(rng *rand.Rand) {
	for _, f := range m.files {
		content := append([]byte(nil), f.durable...)
		for _, op := range f.pending {
			if rng.Intn(2) == 0 {
				continue
			}
			content = applyOp(content, op)
		}
		f.cur = content
		f.durable = append([]byte(nil), content...)
		f.pending = nil
	}
	// Names: a created file that was never made durable may be gone; a removed
	// one that was durable may come back.
	for p := range m.files {
		if !m.durableNames[p] && rng.Intn(2) == 0 {
			delete(m.files, p)
		}
	}
	for p, f := range m.gone {
		if m.durableNames[p] && rng.Intn(2) == 0 {
			m.files[p] = f
			m.durableNames[p] = true
		}
	}
	m.gone = map[string]*memFile{}
	m.durableNames = map[string]bool{}
	for p := range m.files {
		m.durableNames[p] = true
	}
	m.budget = -1
}

func applyOp(content []byte, op memOp) []byte {
	if op.trunc {
		if int64(len(content)) > op.size {
			return content[:op.size]
		}
		return append(content, make([]byte, op.size-int64(len(content)))...)
	}
	end := op.off + int64(len(op.data))
	if end > int64(len(content)) {
		content = append(content, make([]byte, end-int64(len(content)))...)
	}
	copy(content[op.off:], op.data)
	return content
}

type memHandle struct {
	m *memFS
	f *memFile
}

func (h *memHandle) WriteAt(b []byte, off int64) (int, error) {
	h.m.tick()
	data := append([]byte(nil), b...)
	op := memOp{off: off, data: data}
	h.f.cur = applyOp(h.f.cur, op)
	h.f.pending = append(h.f.pending, op)
	return len(b), nil
}

func (h *memHandle) ReadAt(b []byte, off int64) (int, error) {
	if off >= int64(len(h.f.cur)) {
		return 0, io.EOF
	}
	n := copy(b, h.f.cur[off:])
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

func (h *memHandle) Truncate(size int64) error {
	h.m.tick()
	op := memOp{trunc: true, size: size}
	h.f.cur = applyOp(h.f.cur, op)
	h.f.pending = append(h.f.pending, op)
	return nil
}

func (h *memHandle) Sync() error {
	h.m.tick()
	h.f.durable = append([]byte(nil), h.f.cur...)
	h.f.pending = nil
	return nil
}

func (h *memHandle) Close() error { return nil }

func (h *memHandle) Stat() (fs.FileInfo, error) {
	return memInfo{size: int64(len(h.f.cur))}, nil
}

type memInfo struct {
	name string
	size int64
	dir  bool
}

func (i memInfo) Name() string       { return i.name }
func (i memInfo) Size() int64        { return i.size }
func (i memInfo) IsDir() bool        { return i.dir }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) Sys() any           { return nil }
func (i memInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o700
	}
	return 0o600
}

type memEntry struct {
	name string
	dir  bool
	size int64
}

func (e memEntry) Name() string      { return e.name }
func (e memEntry) IsDir() bool       { return e.dir }
func (e memEntry) Type() fs.FileMode { return memInfo{dir: e.dir}.Mode().Type() }
func (e memEntry) Info() (fs.FileInfo, error) {
	return memInfo{name: e.name, size: e.size, dir: e.dir}, nil
}

// Rename moves a file within the in-memory file system. The move is one step, so a
// crash either keeps the old name or shows the new one, as a rename does.
func (m *memFS) Rename(oldpath, newpath string) error {
	oldpath, newpath = filepath.Clean(oldpath), filepath.Clean(newpath)
	f, ok := m.files[oldpath]
	if !ok {
		return pathErr("rename", oldpath, os.ErrNotExist)
	}
	m.tick()
	delete(m.files, oldpath)
	m.files[newpath] = f
	return nil
}
