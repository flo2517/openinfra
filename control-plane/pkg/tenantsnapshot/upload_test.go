package tenantsnapshot

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

type memStore map[string][]byte

func (m memStore) put(_ context.Context, name string, src io.Reader) error {
	var b bytes.Buffer
	if _, err := b.ReadFrom(src); err != nil {
		return err
	}
	m[name] = b.Bytes()
	return nil
}

func (m memStore) get(_ context.Context, name string) ([]byte, error) {
	v, ok := m[name]
	if !ok {
		return nil, errors.New("not found: " + name)
	}
	return v, nil
}

func TestUploadThenDownloadThenOpen(t *testing.T) {
	f := buildFixture(t)
	st := memStore{}
	m, _ := DecodeManifestV1(f.manifest)
	ciphertext := func(i uint32) ([]byte, error) { return f.store[i], nil }
	put := func(ctx context.Context, name string, src io.Reader) error { return st.put(ctx, name, src) }
	if err := UploadSnapshot(context.Background(), put, f.anchor.SnapshotID, f.manifest, f.sig, ciphertext, m.Chunks); err != nil {
		t.Fatal(err)
	}
	man, sig, fetch, err := DownloadSnapshot(context.Background(), st.get, f.anchor.SnapshotID)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := OpenSnapshot(f.anchor, man, sig, fetch, &out); err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(out.Bytes(), f.stream) {
		t.Fatal("restored stream differs")
	}
}

func TestUploadStopsBeforeManifestOnChunkFailure(t *testing.T) {
	f := buildFixture(t)
	st := memStore{}
	m, _ := DecodeManifestV1(f.manifest)
	put := func(_ context.Context, name string, src io.Reader) error {
		if name != "" && len(name) > 0 && name[len(name)-1] == '1' {
			return errors.New("node refused")
		}
		return st.put(context.Background(), name, src)
	}
	err := UploadSnapshot(context.Background(), put, f.anchor.SnapshotID, f.manifest, f.sig,
		func(i uint32) ([]byte, error) { return f.store[i], nil }, m.Chunks)
	if err == nil {
		t.Fatal("chunk failure not reported")
	}
	_, manifestName, _ := ObjectNames(f.anchor.SnapshotID)
	if _, ok := st[manifestName]; ok {
		t.Fatal("manifest written after a failed chunk")
	}
}
