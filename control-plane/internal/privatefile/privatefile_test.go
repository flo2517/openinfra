package privatefile

import (
	"os"
	"path/filepath"
	"testing"
)

func writeWithMode(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("secret"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadRefusesAFileAnyoneElseCanRead(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o666} {
		if _, err := Read(writeWithMode(t, mode)); err == nil {
			t.Fatalf("mode %04o must be refused", mode)
		}
	}
}

func TestReadAcceptsAFileOnlyTheOwnerCanRead(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o400} {
		got, err := Read(writeWithMode(t, mode))
		if err != nil {
			t.Fatalf("mode %04o: %v", mode, err)
		}
		if string(got) != "secret" {
			t.Fatalf("mode %04o: read %q", mode, got)
		}
	}
}

func TestReadFollowsALinkToTheOpenedFile(t *testing.T) {
	loose := writeWithMode(t, 0o644)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(loose, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); err == nil {
		t.Fatal("a link to a file others can read must be refused")
	}
}
