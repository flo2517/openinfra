package tenantdbkeys

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateMakesAVerifiedEd25519ChainAndAMatchingPin(t *testing.T) {
	m, err := Generate(testID1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != testID1+"."+NameSuffix {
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
	a, err := Generate(testID2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(testID2, time.Now())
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
	m, err := Generate(testID3, time.Now())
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
	s := ConnectionString("tenant_app", "0123.pgdb.openinfra.internal", "10.254.0.2", "tenantdb", "/run/tenant/root.pem")
	for _, want := range []string{"sslmode=verify-full", "channel_binding=disable", "sslrootcert=", "hostaddr=10.254.0.2"} {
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
	m, err := Generate(testID4, time.Now())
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
	other, err := Generate(testID4, time.Now())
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
	a, _ := Generate(testID5, time.Now())
	b, _ := Generate(testID5, time.Now())
	if err := VerifyPin(a.ServerCertPEM, b.ServerKeyPin); err == nil {
		t.Fatal("a pin from another database was accepted")
	}
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }

func TestWorkloadIDMustBeALowerCaseUUID(t *testing.T) {
	good := "0b6f2a4e-7c1d-4e8a-9f30-2d5c6b7a8e91"
	if !ValidWorkloadID(good) {
		t.Fatalf("a lower-case UUID must be accepted")
	}
	for _, bad := range []string{"", "*", "*.pgdb.openinfra.internal", "a,b", "a b", "0B6F2A4E-7C1D-4E8A-9F30-2D5C6B7A8E91", "0b6f2a4e-7c1d-4e8a-9f30-2d5c6b7a8e9", "0b6f2a4e-7c1d-4e8a-9f30-2d5c6b7a8e91x", "../x"} {
		if ValidWorkloadID(bad) {
			t.Fatalf("workload id %q must be refused", bad)
		}
		if _, err := Generate(bad, time.Now()); err == nil {
			t.Fatalf("Generate must refuse workload id %q", bad)
		}
	}
}

func TestCertificatesOutlastALongLease(t *testing.T) {
	now := time.Now()
	m, err := Generate("0b6f2a4e-7c1d-4e8a-9f30-2d5c6b7a8e91", now)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(m.ServerCertPEM)
	if block == nil {
		t.Fatal("server certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.NotAfter.Before(now.AddDate(5, 0, 0)) {
		t.Fatalf("certificate expires %v, too early for a long lease", cert.NotAfter)
	}
}

// Valid workload ids for the tests (lower-case UUIDs, the only accepted form).
const (
	testID1 = "0123abcd-0000-4000-8000-000000000001"
	testID2 = "0123abcd-0000-4000-8000-000000000002"
	testID3 = "0123abcd-0000-4000-8000-000000000003"
	testID4 = "0123abcd-0000-4000-8000-000000000004"
	testID5 = "0123abcd-0000-4000-8000-000000000005"
)

// The name in the connection string is the certificate's name; the address only travels as hostaddr.
func TestConnectionStringKeepsTheNameAndGivesTheAddressApart(t *testing.T) {
	s := ConnectionString("tenant", "0123.pgdb.openinfra.internal", "10.254.0.2", "app", "/root.pem")
	if !strings.Contains(s, "@0123.pgdb.openinfra.internal:5432/") {
		t.Fatalf("the name is not the host: %s", s)
	}
	if strings.Contains(s, "@10.254.0.2") {
		t.Fatalf("the address replaced the name: %s", s)
	}
}

// The two settings go together: channel binding off is refused without the full check and the own root.
func TestChannelBindingOffNeedsTheFullCheckAndTheOwnRoot(t *testing.T) {
	if err := CheckClientSettings("verify-full", "disable", "/run/openinfra/secrets/db-root"); err != nil {
		t.Fatalf("the pair is refused: %v", err)
	}
	if err := CheckClientSettings("require", "disable", "/run/openinfra/secrets/db-root"); err == nil {
		t.Fatal("channel binding off accepted without verify-full")
	}
	if err := CheckClientSettings("verify-full", "disable", ""); err == nil {
		t.Fatal("channel binding off accepted without the own root")
	}
	if err := CheckClientSettings("require", "prefer", ""); err != nil {
		t.Fatalf("the default is refused: %v", err)
	}
}

func TestCheckConnectionStringReadsTheStringItself(t *testing.T) {
	root := "/run/openinfra/secrets/db-root"
	good := ConnectionString("tenant", "db.example.net", "10.254.0.5", "app", root)
	if err := CheckConnectionString(good); err != nil {
		t.Fatalf("the string the customer gets is refused: %v", err)
	}
	weak := strings.Replace(good, "sslmode=verify-full", "sslmode=require", 1)
	if err := CheckConnectionString(weak); err == nil {
		t.Fatal("a string with sslmode=require and channel binding off was accepted")
	}
	system := strings.Replace(good, "sslrootcert="+url.QueryEscape(root), "sslrootcert=system", 1)
	if err := CheckConnectionString(system); err == nil {
		t.Fatal("sslrootcert=system was accepted")
	}
}

// TestSharedNameVectorsMatchTheRustCreateCheck reads the vectors the Rust create check and container spec
// also read (agent-executor testdata/database-name-vectors.json). A valid workload id gives the certificate
// name the Rust alias carries; an invalid one has no name on either side (DP119).
func TestSharedNameVectorsMatchTheRustCreateCheck(t *testing.T) {
	raw, err := os.ReadFile("../../../provider-agent/crates/agent-executor/testdata/database-name-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Suffix string `json:"suffix"`
		Cases  []struct {
			Name       string `json:"name"`
			WorkloadID string `json:"workload_id"`
			Valid      bool   `json:"valid"`
			DNSName    string `json:"dns_name"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Suffix != NameSuffix {
		t.Fatalf("the vectors use suffix %q; the code uses %q", doc.Suffix, NameSuffix)
	}
	for _, c := range doc.Cases {
		if ValidWorkloadID(c.WorkloadID) != c.Valid {
			t.Fatalf("%s: ValidWorkloadID = %v, want %v", c.Name, !c.Valid, c.Valid)
		}
		if !c.Valid {
			continue
		}
		m, err := Generate(c.WorkloadID, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if m.Name != c.DNSName {
			t.Fatalf("%s: certificate name %q, want %q", c.Name, m.Name, c.DNSName)
		}
	}
}
