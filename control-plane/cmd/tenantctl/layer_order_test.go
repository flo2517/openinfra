package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/imagelayers"
)

// writeGzipLayer writes content as the given number of gzip members, and returns the layer and
// the diff id a config must name for it: the sha256 of the uncompressed content.
func writeGzipLayer(t *testing.T, dir, name string, content []byte, members int) (imagelayers.Layer, string) {
	t.Helper()
	var buf bytes.Buffer
	chunk := len(content)/members + 1
	for start := 0; start < len(content) || start == 0; start += chunk {
		end := start + chunk
		if end > len(content) {
			end = len(content)
		}
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(content[start:end]); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if end == len(content) {
			break
		}
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	return imagelayers.Layer{Digest: "sha256:" + name, Path: path}, "sha256:" + hex.EncodeToString(sum[:])
}

func TestOrderFollowsTheConfigNotTheFolder(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", []byte("first layer"), 1)
	b, idB := writeGzipLayer(t, dir, "b", []byte("second layer"), 1)
	got, err := orderLayersByDiffIDs([]imagelayers.Layer{a, b}, []string{idB, idA})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Path != b.Path || got[1].Path != a.Path {
		t.Fatalf("the layers must follow the config's order, got %v", got)
	}
}

func TestAWrongValueIsRefusedAndNamesTheLayer(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", []byte("first layer"), 1)
	b, _ := writeGzipLayer(t, dir, "b", []byte("second layer"), 1)
	wrong := "sha256:" + strings.Repeat("0", 64)
	_, err := orderLayersByDiffIDs([]imagelayers.Layer{a, b}, []string{idA, wrong})
	if err == nil || !strings.Contains(err.Error(), wrong) || !strings.Contains(err.Error(), "matches no layer") {
		t.Fatalf("a diff id with no layer must be refused and named, got %v", err)
	}
	// The other way round: the layer b does not match the config's second diff id.
	_, idB2 := writeGzipLayer(t, dir, "c", []byte("third layer"), 1)
	_, err = orderLayersByDiffIDs([]imagelayers.Layer{a, b}, []string{idA, idB2})
	if err == nil || !strings.Contains(err.Error(), idB2) {
		t.Fatalf("an unmatched diff id must be named, got %v", err)
	}
}

func TestARepeatedDiffIDIsPlacedAtEachPosition(t *testing.T) {
	dir := t.TempDir()
	empty, idEmpty := writeGzipLayer(t, dir, "empty", []byte(""), 1)
	top, idTop := writeGzipLayer(t, dir, "top", []byte("top layer"), 1)
	got, err := orderLayersByDiffIDs([]imagelayers.Layer{empty, top}, []string{idEmpty, idTop, idEmpty})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Path != empty.Path || got[1].Path != top.Path || got[2].Path != empty.Path {
		t.Fatalf("a layer the config repeats must be placed at each position, got %v", got)
	}
	if unique := uniqueLayers(got); len(unique) != 2 {
		t.Fatalf("each stored layer is pushed once, got %d", len(unique))
	}
}

func TestALayerFileNoDiffIDNamesIsLeftOut(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", []byte("first layer"), 1)
	b, _ := writeGzipLayer(t, dir, "b", []byte("not in the image"), 1)
	got, err := orderLayersByDiffIDs([]imagelayers.Layer{a, b}, []string{idA})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != a.Path {
		t.Fatalf("a file the config does not name is not part of the image, got %v", got)
	}
}

func TestTheCanonicalManifestListsARepeatedLayerAtEachPosition(t *testing.T) {
	pushed := imagelayers.Manifest{Layers: []imagelayers.LayerEntry{
		{Digest: "sha256:cfg", Size: 10},
		{Digest: "sha256:empty", Size: 20},
		{Digest: "sha256:top", Size: 30},
	}}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if _, err := writeCanonicalManifestOrdered(path, pushed, "sha256:cfg", []string{"sha256:empty", "sha256:top", "sha256:empty"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Layers) != 3 || m.Layers[0].Digest != "sha256:empty" || m.Layers[1].Digest != "sha256:top" || m.Layers[2].Digest != "sha256:empty" {
		t.Fatalf("the manifest must list the layers in the config's order, got %+v", m.Layers)
	}
}

func TestALayerWithSeveralGzipMembersIsRefused(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", []byte("first layer, packed in three members"), 3)
	_, err := orderLayersByDiffIDs([]imagelayers.Layer{a}, []string{idA})
	if err == nil || !strings.Contains(err.Error(), "more than one gzip member") {
		t.Fatalf("a layer with several gzip members must be refused, got %v", err)
	}
}

func TestAnOversizedUncompressedLayerIsRefusedBeforeTheHashEnds(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", bytes.Repeat([]byte("x"), 4096), 1)
	old := layerUncompressedCap
	layerUncompressedCap = 1024
	defer func() { layerUncompressedCap = old }()
	if _, err := orderLayersByDiffIDs([]imagelayers.Layer{a}, []string{idA}); err == nil || !strings.Contains(err.Error(), "above 1024 bytes") {
		t.Fatalf("a layer above the cap must be refused, got %v", err)
	}
}

func TestAGoodImageIsAccepted(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", []byte("first layer"), 1)
	b, idB := writeGzipLayer(t, dir, "b", []byte("second layer"), 1)
	got, err := orderLayersByDiffIDs([]imagelayers.Layer{b, a}, []string{idA, idB})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Path != a.Path || got[1].Path != b.Path {
		t.Fatalf("the good image must come out in the config's order, got %v", got)
	}
}

func TestTheLayerNotNamedByTheConfigIsReported(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", []byte("first layer"), 1)
	b, _ := writeGzipLayer(t, dir, "b", []byte("left out"), 1)
	ordered, err := orderLayersByDiffIDs([]imagelayers.Layer{a, b}, []string{idA})
	if err != nil {
		t.Fatal(err)
	}
	left := leftOutLayers([]imagelayers.Layer{a, b}, ordered)
	if len(left) != 1 || left[0].Digest != b.Digest {
		t.Fatalf("the file the config does not name must be reported by its name, got %v", left)
	}
}

func TestUnpackedTotalCountsARepeatedLayerAtEachPosition(t *testing.T) {
	dir := t.TempDir()
	a, idA := writeGzipLayer(t, dir, "a", bytes.Repeat([]byte("x"), 100), 1)
	ordered, err := orderLayersByDiffIDs([]imagelayers.Layer{a}, []string{idA, idA, idA})
	if err != nil {
		t.Fatal(err)
	}
	total, err := unpackedTotal(ordered)
	if err != nil {
		t.Fatal(err)
	}
	if total != 300 {
		t.Fatalf("a layer repeated three times unpacks to 300 bytes for the Agent, got %d", total)
	}
}

func TestTheUnpackedWarningIsAboveTheAgentsDefault(t *testing.T) {
	if w := unpackedWarning(unpackedWarnBytes); w != "" {
		t.Fatalf("an image at the default is not warned about, got %q", w)
	}
	w := unpackedWarning(unpackedWarnBytes + 1)
	if !strings.Contains(w, "10 GiB") || !strings.Contains(w, "may refuse") {
		t.Fatalf("an image above the default must be warned about, got %q", w)
	}
}

func TestAnImageAboveTheEntryLimitIsWarnedAbout(t *testing.T) {
	dir := t.TempDir()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("f%d", i)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, _ := writeGzipLayer(t, dir, "small", tarBuf.Bytes(), 1)
	entries, err := entryCount([]imagelayers.Layer{layer})
	if err != nil {
		t.Fatal(err)
	}
	if entries != 5 {
		t.Fatalf("five entries counted as %d", entries)
	}
	saved := maxImageEntries
	maxImageEntries = 4
	defer func() { maxImageEntries = saved }()
	if w := entriesWarning(entries); !strings.Contains(w, "5 tar entries") || !strings.Contains(w, "may refuse") {
		t.Fatalf("five entries above a limit of four must be warned about, got %q", w)
	}
	if w := entriesWarning(2); w != "" {
		t.Fatalf("an image at half the limit is not warned about, got %q", w)
	}
}

func TestAnUncountableLayerDoesNotStopPublish(t *testing.T) {
	dir := t.TempDir()
	// A gzip stream of bytes that are not a tar archive (the layers of suite 96 are like this).
	layer, _ := writeGzipLayer(t, dir, "random", []byte("not a tar archive at all, just bytes"), 1)
	note := entriesNote([]imagelayers.Layer{layer})
	if !strings.HasPrefix(note, "note: the tar entries were not counted") {
		t.Fatalf("an unreadable layer must give a note, not an error, got %q", note)
	}
}
