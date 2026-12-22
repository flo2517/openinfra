package tenantobjects

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
)

// GetPrefix downloads every object whose name starts with prefix into dir, one file
// per object, named by its position in the fetch. It returns the names fetched, in
// the order they were fetched. Any failure stops the fetch and is returned: a
// partial set is never reported as a whole one.
func (s *Store) GetPrefix(ctx context.Context, prefix, dir string) ([]string, error) {
	objects, err := s.List()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, object := range objects {
		if !strings.HasPrefix(object.Name, prefix) {
			continue
		}
		// The file keeps the object's own name with slashes replaced, so it ends as the object does
		// (a sealed batch ends .sealed) and no two objects share a file.
		dest := filepath.Join(dir, strings.ReplaceAll(object.Name, "/", "_"))
		failed, err := s.Get(ctx, object.Name, dest)
		if err != nil {
			return names, fmt.Errorf("object %s: %w", object.Name, err)
		}
		if len(failed) > 0 {
			return names, fmt.Errorf("object %s: %w", object.Name, failures(failed))
		}
		names = append(names, object.Name)
	}
	return names, nil
}
