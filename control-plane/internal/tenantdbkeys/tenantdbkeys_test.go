package tenantdbkeys

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateMakesAVerifiedEd25519ChainAndAMatchingPin(t *testing.T) {
	m, err := Generate("0123abcd", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "0123abcd."+NameSuffix {
		t.Fatalf("name = %q", m.Name)
	}
	rootBlock, _ := pem.Decode(m.RootCertPEM)
	root, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if root.PublicKeyAlgorithm != x509.Ed25519 {
		t.Fatalf("root is not Ed25519")
	}
	serverBlock, _ := pem.Decode(m.ServerCertPEM)
	server, err := x509.ParseCertificate(serverBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if server.PublicKeyAlgorithm != x509.Ed25519 {
		t.Fatalf("server certificate is not Ed25519")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := server.Verify(x509.VerifyOptions{DNSName: m.Name, Roots: pool}); err != nil {
		t.Fatalf("server certificate does not verify for its name: %v", err)
	}
	if err := VerifyPin(m.ServerCertPEM, m.ServerKeyPin); err != nil {
		t.Fatalf("pin does not match its certificate: %v", err)
	}
	keyBlock, _ := pem.Decode(m.ServerKeyPEM)
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("server key is not Ed25519")
	}
	if !priv.Public().(ed25519.PublicKey).Equal(server.PublicKey) {
		t.Fatal("server key does not match its certificate")
	}
}

func TestEveryDatabaseGetsNewKeysAndANewPassword(t *testing.T) {
	a, err := Generate("aaaa", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate("aaaa", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if string(a.ServerKeyPEM) == string(b.ServerKeyPEM) || string(a.RootCertPEM) == string(b.RootCertPEM) {
		t.Fatal("two databases share key material")
	}
	if a.Password == b.Password || a.Verifier == b.Verifier {
		t.Fatal("two databases share a password or verifier")
	}
}

func TestPasswordIsSafeForTheVerifierPathAndLongEnough(t *testing.T) {
	m, err := Generate("bbbb", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Password) != 43 {
		t.Fatalf("password length %d, want 43 (256 bits, base64url)", len(m.Password))
	}
	if strings.ContainsAny(m.Password, "' \"\\;") {
		t.Fatal("password holds a character the SQL and the verifier path must not see")
	}
}

func TestScramVerifierMatchesThePasswordItWasMadeFrom(t *testing.T) {
	const password = "correct horse battery staple"
	v, err := ScramVerifier(password)
	if err != nil {
		t.Fatal(err)
	}
	rest := strings.TrimPrefix(v, "SCRAM-SHA-256$")
	iterSalt, keys, ok := strings.Cut(rest, "$")
	if !ok {
		t.Fatalf("verifier shape: %q", v)
	}
	iters, saltB64, _ := strings.Cut(iterSalt, ":")
	storedB64, serverB64, _ := strings.Cut(keys, ":")
	if iters != "4096" {
		t.Fatalf("iterations %q", iters)
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) < 16 {
		t.Fatalf("salt: %v", err)
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, ScramIterations, sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	client := hmacOf(salted, "Client Key")
	stored := sha256.Sum256(client)
	server := hmacOf(salted, "Server Key")
	if base64.StdEncoding.EncodeToString(stored[:]) != storedB64 {
		t.Fatal("StoredKey does not match the password")
	}
	if base64.StdEncoding.EncodeToString(server) != serverB64 {
		t.Fatal("ServerKey does not match the password")
	}
}

func hmacOf(key []byte, label string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

func TestConnectionStringNeverSkipsVerification(t *testing.T) {
	s := ConnectionString("tenant_app", "0123.pgdb.openinfra.internal", "tenantdb", "/run/tenant/root.pem")
	for _, want := range []string{"sslmode=verify-full", "channel_binding=disable", "sslrootcert="} {
		if !strings.Contains(s, want) {
			t.Fatalf("connection string lacks %q: %s", want, s)
		}
	}
	for _, bad := range []string{"sslmode=require", "sslmode=disable", "sslmode=prefer", "sslmode=allow"} {
		if strings.Contains(s, bad) {
			t.Fatalf("connection string uses %q", bad)
		}
	}
}

func TestWriteFilesIsModeZeroSixHundredAndNeverOverwrites(t *testing.T) {
	m, err := Generate("cccc", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "tenant")
	if err := WriteFiles(dir, m); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"server.key": 0o600, "server.crt": 0o600, "root.pem": 0o644} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Fatalf("%s mode %o, want %o", name, info.Mode().Perm(), mode)
		}
	}
	before, _ := os.ReadFile(filepath.Join(dir, "server.key"))
	other, err := Generate("cccc", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFiles(dir, other); err == nil {
		t.Fatal("a second write over existing files was accepted")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "server.key"))
	if !bytesEqual(before, after) {
		t.Fatal("an existing key was overwritten")
	}
}

func TestAMismatchedPinIsRefused(t *testing.T) {
	a, _ := Generate("dddd", time.Now())
	b, _ := Generate("dddd", time.Now())
	if err := VerifyPin(a.ServerCertPEM, b.ServerKeyPin); err == nil {
		t.Fatal("a pin from another database was accepted")
	}
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }
