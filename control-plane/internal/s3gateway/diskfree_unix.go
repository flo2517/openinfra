//go:build linux || darwin

package s3gateway

import "syscall"

// freeSpace is how many bytes this user may still write on the file system of
// directory; known is false where that cannot be asked.
func freeSpace(directory string) (free uint64, known bool, err error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(directory, &stat); err != nil {
		return 0, false, err
	}
	return uint64(stat.Bavail) * uint64(stat.Bsize), true, nil //nolint:gosec,unconvert // the types differ by system
}
