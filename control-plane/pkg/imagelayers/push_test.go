package imagelayers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type fakeStore struct {
	objects map[string][]byte
	fail    error
}

func (f *fakeStore) Put(_ context.Context, name string, source io.Reader, _ []string, replace bool) error {
	if f.fail != nil {
		return f.fail
	}
	if _, exists := f.objects[name]; exists && !replace {
		return errors.New("exists")
	}
	data, err := io.ReadAll(source)
	if err != nil {
		return err
	}
	f.objects[name] = data
	return nil
}

func writeLayer(t *testing.T, content []byte) (string, Layer) {
	t.Helper()
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	path := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return digest, Layer{Digest: digest, Path: path}
}

func names(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func TestSmallLayerIsOneObjectNamedByItsDigest(t *testing.T) {
	content := []byte("small layer")
	digest, layer := writeLayer(t, content)
	store := &fakeStore{objects: map[string][]byte{}}
	manifest, err := PushLayers(context.Background(), store, []Layer{layer}, []string{"n1"})
	if err != nil {
		t.Fatal(err)
	}
	hexPart := strings.TrimPrefix(digest, "sha256:")
	if got := store.objects["layers/"+hexPart]; !bytes.Equal(got, content) {
		t.Fatalf("the single object must hold the layer bytes, got %q", got)
	}
	if len(manifest.Layers) != 1 || len(manifest.Layers[0].Objects) != 1 {
		t.Fatalf("one layer, one object expected: %+v", manifest)
	}
}

func TestLargeLayerIsSplitAndReassemblesToItsDigest(t *testing.T) {
	content := bytes.Repeat([]byte("0123456789"), 25) // 250 bytes
	digest, layer := writeLayer(t, content)
	store := &fakeStore{objects: map[string][]byte{}}
	manifest, err := PushLayersWithCap(context.Background(), store, []Layer{layer}, []string{"n1"}, 100)
	if err != nil {
		t.Fatal(err)
	}
	entry := manifest.Layers[0]
	if len(entry.Objects) != 3 {
		t.Fatalf("250 bytes at a 100 byte cap is 3 objects, got %d", len(entry.Objects))
	}
	var rebuilt []byte
	for _, name := range entry.Objects {
		part, ok := store.objects[name]
		if !ok {
			t.Fatalf("object %s missing; stored %v", name, names(store.objects))
		}
		if int64(len(part)) > 100 {
			t.Fatalf("object %s is %d bytes, over the cap", name, len(part))
		}
		rebuilt = append(rebuilt, part...)
	}
	sum := sha256.Sum256(rebuilt)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		t.Fatal("the parts must reassemble to the layer digest")
	}
}

func TestAFileThatDoesNotMatchItsDigestIsRefusedBeforeAnyWrite(t *testing.T) {
	_, layer := writeLayer(t, []byte("actual bytes"))
	layer.Digest = "sha256:" + strings.Repeat("a", 64)
	store := &fakeStore{objects: map[string][]byte{}}
	if _, err := PushLayers(context.Background(), store, []Layer{layer}, []string{"n1"}); err == nil {
		t.Fatal("a mismatched layer must be refused")
	}
	if len(store.objects) != 0 {
		t.Fatalf("nothing may be written for a refused layer: %v", names(store.objects))
	}
}

func TestATagOrUppercaseDigestIsRefused(t *testing.T) {
	_, layer := writeLayer(t, []byte("x"))
	store := &fakeStore{objects: map[string][]byte{}}
	for _, digest := range []string{"latest", "sha256:" + strings.Repeat("A", 64)} {
		layer.Digest = digest
		if _, err := PushLayers(context.Background(), store, []Layer{layer}, []string{"n1"}); err == nil {
			t.Fatalf("digest %q must be refused", digest)
		}
	}
}

func TestAStoreErrorIsReturned(t *testing.T) {
	_, layer := writeLayer(t, []byte("x"))
	store := &fakeStore{objects: map[string][]byte{}, fail: errors.New("no quorum")}
	if _, err := PushLayers(context.Background(), store, []Layer{layer}, []string{"n1"}); err == nil || !strings.Contains(err.Error(), "no quorum") {
		t.Fatalf("the store error must come back, got %v", err)
	}
}

// A layer above one object is refused before any upload, and nothing is written.
func TestAnOversizedLayerIsRefusedBeforeAnyUpload(t *testing.T) {
	path := filepath.Join(t.TempDir(), strings.Repeat("c", 64))
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(ObjectCapBytes + 1); err != nil {
		t.Fatal(err)
	}
	file.Close()
	store := &fakeStore{objects: map[string][]byte{}}
	_, err = PushLayers(context.Background(), store, []Layer{{Digest: "sha256:" + strings.Repeat("c", 64), Path: path}}, []string{"n"})
	if !errors.Is(err, ErrLayerTooLarge) {
		t.Fatalf("want ErrLayerTooLarge, got %v", err)
	}
	if len(store.objects) != 0 {
		t.Fatalf("a refused push must write nothing, wrote %d objects", len(store.objects))
	}
}

func TestIsLayerObject(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	for name, want := range map[string]bool{
		"layers/" + digest:               true,
		"layers/" + digest + ".part-007": true,
		"layers/" + digest + ".part-7":   false,
		"layers/notes":                   false,
		"backup/layers/" + digest:        false,
		digest:                           false,
	} {
		if got := IsLayerObject(name); got != want {
			t.Errorf("%q: %t", name, got)
		}
	}
}
