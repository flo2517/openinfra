package frontendrelease

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOriginsAreHTTPSOrLoopbackOnly(t *testing.T) {
	ok := []string{"https://app.example.org", "https://app.example.org:8443", "http://localhost:3000", "http://127.0.0.1:8080"}
	bad := []string{"*", "null", "", " https://app.example.org", "https://app.example.org/path", "https://app.example.org?x=1",
		"https://user@app.example.org", "http://app.example.org", "ftp://app.example.org", "https://"}
	for _, origin := range ok {
		if err := validOrigin(origin); err != nil {
			t.Errorf("origin %q refused: %v", origin, err)
		}
	}
	for _, origin := range bad {
		if err := validOrigin(origin); err == nil {
			t.Errorf("origin %q accepted", origin)
		}
	}
}

func TestAManifestRefusesAWildcardOrigin(t *testing.T) {
	files := []ManifestFile{{Path: "index.html", SHA256: "00", Size: 1}}
	if _, err := BuildManifest("bafy-test", files, "https://api.example.org", []string{"*"}, "", time.Now()); err == nil {
		t.Fatal("a wildcard login origin was accepted into a manifest")
	}
	if _, err := BuildManifest("bafy-test", files, "https://api.example.org", []string{"https://app.example.org"}, "", time.Now()); err != nil {
		t.Fatalf("a valid manifest was refused: %v", err)
	}
}

func TestSymlinksAreRefusedNotFollowed(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "key.seed")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "index.html"), []byte("<html></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(tree, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := HashTree(tree); err == nil {
		t.Fatal("a symlink was hashed into a release")
	}
	if err := copyTree(tree, t.TempDir()); err == nil {
		t.Fatal("a symlink was copied into a release")
	}
}

func TestAManifestRefusesOneBadOriginInAList(t *testing.T) {
	files := []ManifestFile{{Path: "index.html", SHA256: "00", Size: 1}}
	if _, err := BuildManifest("bafy-test", files, "", []string{"https://app.example.org", "https://app.example.org/path"}, "", time.Now()); err == nil {
		t.Fatal("a list holding one origin with a path was accepted into a manifest")
	}
	if _, err := BuildManifest("bafy-test", files, "", []string{"https://app.example.org", "http://127.0.0.1:3000"}, "", time.Now()); err != nil {
		t.Fatalf("a valid origin list was refused: %v", err)
	}
}

func TestAnEmptyOriginListAdmitsNoOrigin(t *testing.T) {
	if IsAllowedOrigin("https://app.example.org", nil) {
		t.Fatal("an empty allow list admitted an origin")
	}
}
