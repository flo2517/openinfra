package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImagesRefusesAMissingFlagBeforeAnyWork(t *testing.T) {
	var stderr bytes.Buffer
	err := runImages([]string{"push-layers", "--layers", t.TempDir()}, &stderr, &stderr)
	if err == nil || !strings.Contains(err.Error(), "missing required flag:") {
		t.Fatalf("a missing required flag must be refused, got: %v", err)
	}
}

func TestImagesRefusesAnUnknownCommand(t *testing.T) {
	var stderr bytes.Buffer
	if err := runImages([]string{"pull"}, &stderr, &stderr); err == nil {
		t.Fatal("an unknown images command must be refused")
	}
}

func TestLayersFromDirOnlyTakesDigestNamedFiles(t *testing.T) {
	dir := t.TempDir()
	good := strings.Repeat("a", 64)
	if err := os.WriteFile(filepath.Join(dir, good), []byte("layer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("note"), 0o600); err != nil {
		t.Fatal(err)
	}
	layers, err := layersFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(layers) != 1 || layers[0].Digest != "sha256:"+good {
		t.Fatalf("only the digest-named file is a layer: %+v", layers)
	}
}

func TestLayersFromDirRefusesAnEmptyDirectory(t *testing.T) {
	if _, err := layersFromDir(t.TempDir()); err == nil {
		t.Fatal("a directory with no layer files must be refused")
	}
}
