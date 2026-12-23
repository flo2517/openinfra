package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/pkg/imagelayers"
)

// TestPushLayersManifestVector writes the canonical manifest push-layers writes for a fixed
// image and checks it against the file the Agent's Rust tests read (ADR-077 K1, PL1). Set
// OPENINFRA_REGENERATE_PUSH_MANIFEST=1 to rewrite the vector.
func TestPushLayersManifestVector(t *testing.T) {
	const configDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const layerDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	pushed := imagelayers.Manifest{Layers: []imagelayers.LayerEntry{
		{Digest: configDigest, Size: 1},
		{Digest: layerDigest, Size: 5},
	}}
	vector := filepath.Join("..", "..", "..", "provider-agent", "crates", "agent-core", "testdata", "push-layers-manifest.json")
	if os.Getenv("OPENINFRA_REGENERATE_PUSH_MANIFEST") == "1" {
		if _, err := writeCanonicalManifest(vector, pushed, configDigest); err != nil {
			t.Fatal(err)
		}
	}
	got := filepath.Join(t.TempDir(), "manifest.json")
	digest, err := writeCanonicalManifest(got, pushed, configDigest)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(vector)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	have, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	if string(have) != string(want) {
		t.Fatalf("push-layers wrote other bytes than the vector:\n%s\nvs\n%s", have, want)
	}
	if digest == "" {
		t.Fatal("no digest printed")
	}
}
