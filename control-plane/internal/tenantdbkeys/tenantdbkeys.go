// Package tenantdbkeys makes the tenant's material for one managed database (ADR-075 Amendment 1,
// DP16 revision 4, sections 2, 3 and 7): a fresh Ed25519 root and server certificate, a random password,
// its SCRAM-SHA-256 verifier, the server key pin, and the connection string the tenant uses.
//
// Nothing here prints or logs a secret. Files are created 0600 and are never overwritten.
package tenantdbkeys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// NameSuffix is the fixed suffix of a database's DNS name (section 7). The name is
// `<database-workload-id>.pgdb.openinfra.internal`; it is checked by the certificate.
const NameSuffix = "pgdb.openinfra.internal"

// ScramIterations is the SCRAM iteration count the verifier uses (PostgreSQL's default).
const ScramIterations = 4096

// CertLifetime is the lifetime of the database's root and server certificates. It is long on purpose: each
// database has its own root, whose private key is discarded after the server certificate is signed, and
// nothing renews these certificates. A shorter lifetime would end a database whose lease is longer than the
// certificate, so expiry protects nothing here. Trust rests on the pinned server key, not on the date.
const CertLifetime = 10 * 365 * 24 * time.Hour

// workloadIDPattern is the only accepted form of a workload id: a lower-case UUID. The id becomes part of a
// DNS name and a certificate subject, so nothing else (wildcards, separators, spaces) may pass.
var workloadIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidWorkloadID reports whether id is a lower-case UUID.
func ValidWorkloadID(id string) bool {
	return workloadIDPattern.MatchString(id)
}

// Material is everything the tenant needs for one database. Secret fields are never printed by this package.
type Material struct {
	// Name is the database's DNS name, covered by the server certificate.
	Name string
	// RootCertPEM is the database's own root certificate, the tenant's sslrootcert.
	RootCertPEM []byte
	// ServerCertPEM and ServerKeyPEM are the server's certificate chain and key (secret).
	ServerCertPEM []byte
	ServerKeyPEM  []byte
	// ServerKeyPin is the SHA-256 of the server certificate's SPKI: the signed block's server_key (32 bytes).
	ServerKeyPin []byte
	// Password is the tenant role's password (secret). Shown to the tenant once; never stored by this package.
	Password string
	// Verifier is the SCRAM-SHA-256 verifier of Password, the text that goes into the init script (secret-derived).
	Verifier string
}

// Generate makes fresh material for one database. workloadID is the database's workload id (the DNS
// label), the same id the signed spec names. Every call makes new keys and a new password.
func Generate(workloadID string, now time.Time) (Material, error) {
	if !ValidWorkloadID(workloadID) {
		return Material{}, errors.New("tenantdbkeys: the workload id must be a lower-case UUID")
	}
	name := workloadID + "." + NameSuffix

	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Material{}, fmt.Errorf("tenantdbkeys: root key: %w", err)
	}
	rootSerial, err := randomSerial()
	if err != nil {
		return Material{}, err
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          rootSerial,
		Subject:               pkix.Name{CommonName: "openinfra managed database root " + workloadID},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(CertLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootPub, rootPriv)
	if err != nil {
		return Material{}, fmt.Errorf("tenantdbkeys: root certificate: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return Material{}, fmt.Errorf("tenantdbkeys: root certificate: %w", err)
	}

	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Material{}, fmt.Errorf("tenantdbkeys: server key: %w", err)
	}
	serverSerial, err := randomSerial()
	if err != nil {
		return Material{}, err
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: serverSerial,
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(CertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, rootCert, serverPub, rootPriv)
	if err != nil {
		return Material{}, fmt.Errorf("tenantdbkeys: server certificate: %w", err)
	}
	serverCert, err := x509.ParseCertificate(serverDER)
	if err != nil {
		return Material{}, fmt.Errorf("tenantdbkeys: server certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverPriv)
	if err != nil {
		return Material{}, fmt.Errorf("tenantdbkeys: server key: %w", err)
	}

	spki := sha256.Sum256(serverCert.RawSubjectPublicKeyInfo)

	password, err := randomPassword()
	if err != nil {
		return Material{}, err
	}
	verifier, err := ScramVerifier(password)
	if err != nil {
		return Material{}, err
	}

	return Material{
		Name:          name,
		RootCertPEM:   pemBlock("CERTIFICATE", rootDER),
		ServerCertPEM: pemBlock("CERTIFICATE", serverDER),
		ServerKeyPEM:  pemBlock("PRIVATE KEY", keyDER),
		ServerKeyPin:  spki[:],
		Password:      password,
		Verifier:      verifier,
	}, nil
}

// ScramVerifier returns the SCRAM-SHA-256 verifier of password, in the form PostgreSQL stores:
// SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>, each base64 with padding (RFC 5802, RFC 7677).
func ScramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("tenantdbkeys: salt: %w", err)
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, ScramIterations, sha256.Size)
	if err != nil {
		return "", fmt.Errorf("tenantdbkeys: salted password: %w", err)
	}
	clientKey := hmacSHA256(salted, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	serverKey := hmacSHA256(salted, []byte("Server Key"))
	enc := base64.StdEncoding
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s",
		ScramIterations,
		enc.EncodeToString(salt),
		enc.EncodeToString(storedKey[:]),
		enc.EncodeToString(serverKey),
	), nil
}

// ConnectionString is the string the tenant uses (section 7): verify-full with the database's own root
// certificate, and channel_binding=disable, which an Ed25519 certificate needs. It never skips verification.
// rootCertPath is where the tenant stores the root certificate.
func ConnectionString(role, name, database, rootCertPath string) string {
	q := url.Values{}
	q.Set("sslmode", "verify-full")
	q.Set("sslrootcert", rootCertPath)
	q.Set("channel_binding", "disable")
	u := url.URL{
		Scheme:   "postgresql",
		User:     url.User(role),
		Host:     name + ":5432",
		Path:     "/" + database,
		RawQuery: q.Encode(),
	}
	return u.String()
}

// WriteFiles writes the tenant's files into dir: the root certificate (0644, the tenant needs it) and the
// server certificate and key (0600). A file that already exists is never overwritten. Nothing is printed.
func WriteFiles(dir string, m Material) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("tenantdbkeys: directory: %w", err)
	}
	files := []struct {
		name string
		data []byte
		mode fs.FileMode
	}{
		{"root.pem", m.RootCertPEM, 0o644},
		{"server.crt", m.ServerCertPEM, 0o600},
		{"server.key", m.ServerKeyPEM, 0o600},
	}
	for _, f := range files {
		if err := writeNew(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

func writeNew(path string, data []byte, mode fs.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("tenantdbkeys: %s already exists; it is never overwritten", filepath.Base(path))
		}
		return fmt.Errorf("tenantdbkeys: %s: %w", filepath.Base(path), err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("tenantdbkeys: %s: %w", filepath.Base(path), err)
	}
	// DK2: the bytes are on disk before the file is reported written, so a power cut cannot leave an
	// empty password or key behind a submit that went out.
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("tenantdbkeys: %s: %w", filepath.Base(path), err)
	}
	return file.Close()
}

// syncDir makes the directory entries of dir durable (DK2): the names of the files written into it.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("tenantdbkeys: directory: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("tenantdbkeys: directory: %w", err)
	}
	return d.Close()
}

// VerifyPin checks that the server certificate's SPKI hashes to pin (the signed block's server_key).
func VerifyPin(serverCertPEM, pin []byte) error {
	block, _ := pem.Decode(serverCertPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("tenantdbkeys: the server certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("tenantdbkeys: the server certificate: %w", err)
	}
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if len(pin) != sha256.Size || subtle.ConstantTimeCompare(spki[:], pin) != 1 {
		return errors.New("tenantdbkeys: the server certificate does not match the pin")
	}
	return nil
}

func pemBlock(kind string, der []byte) []byte {
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: kind, Bytes: der})
	return buf.Bytes()
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func randomSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("tenantdbkeys: serial: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil
}

// randomPassword is 256 random bits, base64url without padding: 43 characters, no quote or space.
func randomPassword() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("tenantdbkeys: password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
