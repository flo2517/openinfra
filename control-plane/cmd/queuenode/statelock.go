package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockStateDir takes an exclusive lock on a node directory (the state folder, or the store folder too; QG102) for the life of the returned file (QG102).
// A running node holds it, so the repair command refuses to open the same store beside it: a repair
// that opens a store in the middle of its writes can mark a healthy replica lost, and a lost replica
// does not vote again. Close the file to release the lock.
func lockStateDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "queuenode.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("the state directory %s is in use by a running queuenode (or a repair); refusing: %w", dir, err)
	}
	return f, nil
}
