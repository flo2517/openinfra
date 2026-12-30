package queuestore

import (
	"io/fs"
	"os"
)

// fsFile is the part of *os.File the store uses. Tests substitute a file
// layer that can drop unsynced writes (see memfs_test.go).
type fsFile interface {
	WriteAt(b []byte, off int64) (int, error)
	ReadAt(b []byte, off int64) (int, error)
	Truncate(size int64) error
	Sync() error
	Close() error
	Stat() (fs.FileInfo, error)
}

// fileSystem is every file-system operation the store performs.
type fileSystem interface {
	Rename(oldpath, newpath string) error
	OpenFile(name string, flag int, perm fs.FileMode) (fsFile, error)
	Remove(name string) error
	MkdirAll(path string, perm fs.FileMode) error
	ReadDir(name string) ([]fs.DirEntry, error)
	ReadFile(name string) ([]byte, error)
	Stat(name string) (fs.FileInfo, error)
	// SyncDir fsyncs a directory, making its entries durable.
	SyncDir(dir string) error
}

// fsys is the file layer the store uses. Production code never changes it;
// tests install a fault-injecting one with useFS.
var fsys fileSystem = osFS{}

// useFS installs f for the duration of a test and returns a function that
// restores the previous layer.
func useFS(f fileSystem) (restore func()) {
	prev := fsys
	fsys = f
	return func() { fsys = prev }
}

type osFS struct{}

func (osFS) OpenFile(name string, flag int, perm fs.FileMode) (fsFile, error) {
	f, err := os.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (osFS) Remove(name string) error                     { return os.Remove(name) }
func (osFS) Rename(oldpath, newpath string) error         { return os.Rename(oldpath, newpath) }
func (osFS) MkdirAll(path string, perm fs.FileMode) error { return os.MkdirAll(path, perm) }
func (osFS) ReadDir(name string) ([]fs.DirEntry, error)   { return os.ReadDir(name) }
func (osFS) ReadFile(name string) ([]byte, error)         { return os.ReadFile(name) }
func (osFS) Stat(name string) (fs.FileInfo, error)        { return os.Stat(name) }

func (osFS) SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
