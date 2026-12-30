package queuereplica

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// certFile is the certificate file the agent-cli writes (queue_replica_cert.rs,
// CertificateFile): hex fields, the same keys.
type certFile struct {
	Genesis   string `json:"genesis"`
	Provider  string `json:"provider"`
	NodeKey   string `json:"node_key"`
	Purpose   string `json:"purpose"`
	IssuedAt  uint64 `json:"issued_at"`
	NotAfter  uint64 `json:"not_after"`
	Signature string `json:"signature"`
}

// ParseCertificate decodes a certificate file's contents. A field of the wrong length
// is refused. It does not check the signature: Verify does, against the provider's key.
func ParseCertificate(raw []byte) (Certificate, error) {
	var f certFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return Certificate{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var c Certificate
	fields := []struct {
		name string
		val  string
		dst  []byte
	}{
		{"genesis", f.Genesis, c.Genesis[:]},
		{"provider", f.Provider, c.Provider[:]},
		{"node_key", f.NodeKey, c.NodeKey[:]},
		{"signature", f.Signature, c.Signature[:]},
	}
	for _, x := range fields {
		b, err := hex.DecodeString(x.val)
		if err != nil || len(b) != len(x.dst) {
			return Certificate{}, fmt.Errorf("%w: %s must be %d hex bytes", ErrInvalid, x.name, len(x.dst))
		}
		copy(x.dst, b)
	}
	c.Purpose, c.IssuedAt, c.NotAfter = f.Purpose, f.IssuedAt, f.NotAfter
	return c, nil
}

// LoadCertificate reads a certificate file. The file must be a regular file that is
// not readable by others (the same rule as the node key, QG29).
func LoadCertificate(path string) (Certificate, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Certificate{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return Certificate{}, fmt.Errorf("%w: %s must be a regular file readable only by its owner", ErrInvalid, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Certificate{}, err
	}
	return ParseCertificate(raw)
}

// MarshalCertificate encodes a certificate in the file format ParseCertificate reads.
func MarshalCertificate(c Certificate) ([]byte, error) {
	return json.Marshal(certFile{
		Genesis: hex.EncodeToString(c.Genesis[:]), Provider: hex.EncodeToString(c.Provider[:]),
		NodeKey: hex.EncodeToString(c.NodeKey[:]), Purpose: c.Purpose,
		IssuedAt: c.IssuedAt, NotAfter: c.NotAfter, Signature: hex.EncodeToString(c.Signature[:]),
	})
}
