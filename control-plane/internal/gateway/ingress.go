package gateway

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"

	"golang.org/x/crypto/blake2b"

	"github.com/openinfra/network/internal/compositesig"
)

// IngressContext is the composite-signature context of a tenant's ingress
// declaration (ADR-069 Amendment 2 §2).
const IngressContext = "openinfra/gateway-ingress/v1"

const suffixLen = 16

// MaxIngressExpiryBlocks bounds how far ahead a declaration may expire: one day
// of 3 s blocks (ADR-069 Amendment 2 §2, field 9).
const MaxIngressExpiryBlocks = 28800

var labelPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

// suffixTag separates the suffix hash from every other use of the key (GR4).
const suffixTag = "openinfra/gateway-ingress-suffix/v1\x00"

var (
	ErrIngressRefused = errors.New("ingress declaration refused")
)

// ValidLabel applies the label rules of ADR-069 Amendment 2 §5 (GR5): lowercase
// letters, digits and hyphens; no leading or trailing hyphen; no hyphen in
// positions 3 and 4 (so no "xn--" form).
func ValidLabel(label string) bool {
	if !labelPattern.MatchString(label) {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	if len(label) >= 4 && label[2] == '-' && label[3] == '-' {
		return false
	}
	return true
}

// IngressDeclaration is the small record a tenant signs for ONE gateway. It holds
// no spec content (ADR-045). A tenant that uses several gateways signs one
// declaration per gateway, so no gateway sees the others (GR6b).
type IngressDeclaration struct {
	Label        string
	Suffix       [suffixLen]byte
	Lease        uint64
	Port         uint16
	Genesis      [32]byte
	Account      [32]byte
	Gateway      [32]byte
	Revision     uint64
	Expiry       uint64
	CompositeKey []byte
	Signature    []byte
}

// SuffixOf is the route suffix of a key and a label: the first 128 bits of the
// BLAKE2b-256 of a tag, the composite public key and the label (GR4).
func SuffixOf(compositePublic []byte, label string) [suffixLen]byte {
	var b bytes.Buffer
	b.WriteString(suffixTag)
	b.Write(compositePublic)
	b.WriteByte(byte(len(label)))
	b.WriteString(label)
	h := blake2b.Sum256(b.Bytes())
	var s [suffixLen]byte
	copy(s[:], h[:suffixLen])
	return s
}

// Message is the canonical byte string the tenant signs. Every field is fixed
// width or length-prefixed.
func (d IngressDeclaration) Message() ([]byte, error) {
	if !ValidLabel(d.Label) {
		return nil, fmt.Errorf("%w: label %q", ErrIngressRefused, d.Label)
	}
	var b bytes.Buffer
	b.WriteByte(byte(len(d.Label)))
	b.WriteString(d.Label)
	b.Write(d.Suffix[:])
	var u8 [8]byte
	binary.BigEndian.PutUint64(u8[:], d.Lease)
	b.Write(u8[:])
	var u2 [2]byte
	binary.BigEndian.PutUint16(u2[:], d.Port)
	b.Write(u2[:])
	b.Write(d.Genesis[:])
	b.Write(d.Account[:])
	b.Write(d.Gateway[:])
	binary.BigEndian.PutUint64(u8[:], d.Revision)
	b.Write(u8[:])
	binary.BigEndian.PutUint64(u8[:], d.Expiry)
	b.Write(u8[:])
	return b.Bytes(), nil
}

// Digest identifies the signed content of a declaration. A repeat of the same
// revision with the same digest is the same declaration (GR6c).
func (d IngressDeclaration) Digest() ([32]byte, error) {
	msg, err := d.Message()
	if err != nil {
		return [32]byte{}, err
	}
	return blake2b.Sum256(msg), nil
}

// Sign is what the tenant does. It binds the key to the account and the suffix
// before it signs, so the result always passes VerifyDeclaration.
func Sign(key *compositesig.PrivateKey, d IngressDeclaration) (IngressDeclaration, error) {
	pub := key.PublicKey()
	copy(d.Account[:], pub[:32])
	d.CompositeKey = pub
	d.Suffix = SuffixOf(pub, d.Label)
	msg, err := d.Message()
	if err != nil {
		return d, err
	}
	sig, err := key.Sign(IngressContext, msg)
	if err != nil {
		return d, err
	}
	d.Signature = sig
	return d, nil
}

// VerifyDeclaration runs the checks that need no chain state (ADR-069 Amendment 2
// §3, steps 2 and 3). The caller does the consumer binding (step 1), and the rest.
func VerifyDeclaration(d IngressDeclaration) error {
	if _, err := compositesig.ParamSetOfPublicKey(d.CompositeKey); err != nil {
		return fmt.Errorf("%w: composite key: %v", ErrIngressRefused, err)
	}
	if !bytes.Equal(d.CompositeKey[:32], d.Account[:]) {
		return fmt.Errorf("%w: the key's Ed25519 half is not the tenant account", ErrIngressRefused)
	}
	if SuffixOf(d.CompositeKey, d.Label) != d.Suffix {
		return fmt.Errorf("%w: the route suffix does not match the key", ErrIngressRefused)
	}
	msg, err := d.Message()
	if err != nil {
		return err
	}
	if err := compositesig.Verify(d.CompositeKey, IngressContext, msg, d.Signature); err != nil {
		return fmt.Errorf("%w: signature: %v", ErrIngressRefused, err)
	}
	return nil
}
