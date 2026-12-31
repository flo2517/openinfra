// Package privatefile reads a private key file. The file must not be readable by group or others: a key a
// stranger can read is refused, as the seed files of the composite signature are. The check is made on the file
// that is opened (fstat), so the file cannot be swapped between the check and the read. A symbolic link is
// followed, as the container platforms mount secrets that way.
package privatefile

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// Read returns the contents of the private key file at path, or an error if the file is not a regular file or has
// a group or other permission bit set.
func Read(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %04o; it must not be readable by group or others (chmod 0600)", path, info.Mode().Perm())
	}
	contents, err := io.ReadAll(file)
	if err != nil {
		return nil, errors.Join(errors.New("read private key file"), err)
	}
	return contents, nil
}
