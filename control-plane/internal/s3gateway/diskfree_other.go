//go:build !linux && !darwin

package s3gateway

// freeSpace cannot be asked here; the other bounds on unfinished uploads apply.
func freeSpace(string) (free uint64, known bool, err error) { return 0, false, nil }
