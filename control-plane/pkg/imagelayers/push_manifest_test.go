package imagelayers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// recordingStore keeps every object it is asked to store, by name, and can refuse every write.
type recordingStore struct {
	objects map[string][]byte
	fail    error
}

func (s *recordingStore) Put(_ context.Context, name string, source io.Reader, _ []string, _ bool) error {
	if s.fail != nil {
		return s.fail
	}
	data, err := io.ReadAll(source)
	if err != nil {
		return err
	}
	s.objects[name] = data
	return nil
}

func digestOfBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeManifestFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The manifest's bytes are stored as one object under manifests/<hex>, on the nodes the caller
// names, and the entry records the digest the Agent will check.
func TestPushManifestStoresTheExactBytesAsOneObject(t *testing.T) {
	data := []byte(`{"schemaVersion":2}` + "\n")
	digest := digestOfBytes(data)
	store := &recordingStore{objects: map[string][]byte{}}

	entry, err := PushManifest(context.Background(), store, writeManifestFile(t, data), digest, []string{"127.0.0.1:1"})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	hexPart := digest[len("sha256:"):]
	if want := []string{"manifests/" + hexPart}; len(entry.Objects) != 1 || entry.Objects[0] != want[0] {
		t.Fatalf("objects = %v, want %v", entry.Objects, want)
	}
	if !bytes.Equal(store.objects["manifests/"+hexPart], data) {
		t.Fatal("the stored manifest is not the file's bytes")
	}
	if entry.Digest != digest || entry.Size != int64(len(data)) {
		t.Fatalf("entry = %+v", entry)
	}
}

// A manifest file that does not hash to the digest it is pushed under is refused before any upload.
func TestPushManifestRefusesAFileThatDoesNotMatchItsDigest(t *testing.T) {
	store := &recordingStore{objects: map[string][]byte{}}
	wrong := digestOfBytes([]byte("something else"))
	if _, err := PushManifest(context.Background(), store, writeManifestFile(t, []byte("real")), wrong, []string{"127.0.0.1:1"}); err == nil {
		t.Fatal("a mismatched manifest was accepted")
	}
	if len(store.objects) != 0 {
		t.Fatal("a mismatched manifest was uploaded")
	}
}

// A failed upload is an error the caller must act on: no entry is returned, so the list that
// publish-part reads is never written with a manifest that is not on the nodes.
func TestPushManifestFailureIsAnError(t *testing.T) {
	data := []byte("manifest")
	store := &recordingStore{objects: map[string][]byte{}, fail: errors.New("node unreachable")}
	entry, err := PushManifest(context.Background(), store, writeManifestFile(t, data), digestOfBytes(data), []string{"127.0.0.1:1"})
	if err == nil {
		t.Fatal("a failed upload returned no error")
	}
	if entry.Digest != "" || len(entry.Objects) != 0 {
		t.Fatalf("a failed upload returned an entry: %+v", entry)
	}
}

// The list carries the manifest entry, and an older list without one still reads as before.
func TestManifestListKeepsTheCanonicalManifestEntry(t *testing.T) {
	entry := LayerEntry{Digest: "sha256:" + hex.EncodeToString(make([]byte, 32)), Size: 7, Objects: []string{"manifests/00"}}
	list := Manifest{Layers: []LayerEntry{}, CanonicalManifest: &entry}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	var back Manifest
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.CanonicalManifest == nil || back.CanonicalManifest.Objects[0] != "manifests/00" {
		t.Fatalf("round trip lost the entry: %s", raw)
	}
	var old Manifest
	if err := json.Unmarshal([]byte(`{"layers":[]}`), &old); err != nil || old.CanonicalManifest != nil {
		t.Fatalf("an old list did not read: %v", err)
	}
}
