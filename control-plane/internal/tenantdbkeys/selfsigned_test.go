package tenantdbkeys

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The tenant's root file and the server certificate are one self-signed, non-CA certificate, and
// the certificate verifies as a server for its name when the root file is the only trust anchor.
// The test uses the files our own writer produces, not a hand-made certificate.
func TestWrittenRootFileIsTheSelfSignedServerCertificate(t *testing.T) {
	m, err := Generate(testID1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := WriteFiles(dir, m); err != nil {
		t.Fatal(err)
	}
	rootFile, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rootFile) != string(serverFile) {
		t.Fatal("root.pem is not the server certificate")
	}
	block, _ := pem.Decode(rootFile)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.IsCA {
		t.Fatal("the server certificate must not be a CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: m.Name, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("server certificate does not verify with its own root file: %v", err)
	}
	// OpenSSL is what libpq uses. Skipped where it is not installed.
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}
	out, err := exec.Command(openssl, "verify", "-CAfile", filepath.Join(dir, "root.pem"),
		"-purpose", "sslserver", "-verify_hostname", m.Name, filepath.Join(dir, "server.crt")).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl does not accept the written files: %v: %s", err, out)
	}
}
