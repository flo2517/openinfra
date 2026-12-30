package tenantdbkeys

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteAllThenReadFilesRoundTripsAndRefusesAMismatchedPin(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	m, err := Generate("67e55044-10b1-426f-9247-bb680e5fe0c8", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	gid, err := NewGroupID()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteAll(dir, m, gid); err != nil {
		t.Fatal(err)
	}
	if err := WriteAll(dir, m, gid); err == nil {
		t.Fatal("a second write must never overwrite the keys")
	}
	f, err := ReadFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if f.GroupID != gid || string(f.Verifier) != m.Verifier {
		t.Fatal("the files must read back as written")
	}
	pwInfo, err := os.Stat(filepath.Join(dir, PasswordFile))
	if err != nil || pwInfo.Mode().Perm() != 0o600 {
		t.Fatalf("the password file must be mode 0600: %v", err)
	}
	// A pin that does not match the certificate is refused.
	if err := os.WriteFile(filepath.Join(dir, PinFile), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFiles(dir); err == nil {
		t.Fatal("a mismatched pin must be refused")
	}
}
