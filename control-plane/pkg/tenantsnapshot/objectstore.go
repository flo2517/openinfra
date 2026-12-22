package tenantsnapshot

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/openinfra/network/pkg/tenantobjects"
)

// StoreAdapter turns the object store of #488 into the ObjectPut and ObjectGet
// that this package's upload and download take. A put never replaces an
// existing name: a snapshot's objects are written once, so a reused snapshot ID
// fails instead of overwriting an earlier snapshot's objects. A get reads the
// object through a temporary file in tmpDir, because the store writes files, and
// returns its bytes.
func StoreAdapter(store *tenantobjects.Store, nodes []tenantobjects.NodeAddress, tmpDir string) (ObjectPut, ObjectGet) {
	put := func(ctx context.Context, name string, source io.Reader) error {
		if _, err := store.Put(ctx, name, source, nodes, false); err != nil {
			return fmt.Errorf("tenantsnapshot: put %s: %w", name, err)
		}
		return nil
	}
	get := func(ctx context.Context, name string) ([]byte, error) {
		f, err := os.CreateTemp(tmpDir, "snapshot-get-*")
		if err != nil {
			return nil, err
		}
		path := f.Name()
		f.Close()
		defer os.Remove(path)
		if _, err := store.Get(ctx, name, path); err != nil {
			return nil, fmt.Errorf("tenantsnapshot: get %s: %w", name, err)
		}
		return os.ReadFile(filepath.Clean(path))
	}
	return put, get
}
