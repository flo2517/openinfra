package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The e2e tag removes the pre-payment check, so it may appear only where the e2e suite builds the tool,
// and never in a release, a Docker build or a CI workflow that ships a binary.
func TestTheE2ESignerTagAppearsOnlyInTheSuiteBuild(t *testing.T) {
	const tag = "e2e_no_signer_precheck"
	root := filepath.Join("..", "..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "target", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if rel == filepath.Join("tests", "e2e", "suites", "116-image-signer-policy.sh") ||
			strings.HasPrefix(rel, filepath.Join("control-plane", "cmd", "tenantctl", "signer_precheck")) {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), tag) {
			t.Errorf("%s names the e2e tag %s; only the suite may build the tool with it", rel, tag)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
