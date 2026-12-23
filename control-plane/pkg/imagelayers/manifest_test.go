package imagelayers

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

type vectorFile struct {
	Cases []struct {
		Name      string       `json:"name"`
		MediaType string       `json:"media_type"`
		Config    Descriptor   `json:"config"`
		Layers    []Descriptor `json:"layers"`
		Bytes     string       `json:"bytes"`
	} `json:"cases"`
}

// The same vectors are read by the Rust test in agent-core (lease_layers).
func TestCanonicalManifestMatchesTheSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/canonical-manifest-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		got, err := CanonicalManifest(c.MediaType, c.Config, c.Layers)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(got) != c.Bytes {
			t.Fatalf("%s:\n got %s\nwant %s", c.Name, got, c.Bytes)
		}
	}
}

func TestCanonicalManifestRefusesNoMediaType(t *testing.T) {
	if _, err := CanonicalManifest("", Descriptor{}, nil); err == nil {
		t.Fatal("a manifest without a media type must be refused")
	}
}

func TestCanonicalManifestDoesNotEscapeHTML(t *testing.T) {
	got, err := CanonicalManifest("application/vnd.docker.distribution.manifest.v2+json", Descriptor{MediaType: "a<b>&c", Digest: "sha256:" + string(bytes.Repeat([]byte("0"), 64))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(got, []byte(`\u003c`)) {
		t.Fatalf("html characters must stay literal: %s", got)
	}
}
