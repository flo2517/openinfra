package gateway

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"golang.org/x/crypto/blake2b"

	"github.com/openinfra/network/internal/compositesig"
)

// IngressContext is the composite-signature context of a tenant's ingress
// declaration (ADR-069 Amendment 2 §2).
const IngressContext = "openinfra/gateway-ingress/v1"

const (
	maxLabel    = 63
	maxGateways = 64
	suffixLen   = 16
)

var labelPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

// suffixTag separates the suffix hash from every other use of the key (GR4).
const suffixTag = "openinfra/gateway-ingress-suffix/v1\x00"

// ValidLabel applies the label rules of ADR-069 Amendment 2 §5 (GR5): lowercase
// letters, digits and hyphens; no leading or trailing hyphen; no hyphen in
// positions 3 and 4 (so no "xn--" form). The label is in the host name and is
// visible to every TLS client, so it is held to these rules.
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

var (
	ErrIngressRefused   = errors.New("ingress declaration refused")
	ErrIngressRevision  = errors.New("ingress revision is not newer than the last accepted")
	ErrIngressExpired   = errors.New("ingress declaration has expired")
	ErrIngressNotListed = errors.New("this gateway is not an allowed gateway of the declaration")
)

// IngressDeclaration is the small record a tenant signs for a gateway. It holds
// no spec content (ADR-045).
type IngressDeclaration struct {
	Label        string
	Suffix       [suffixLen]byte
	Lease        uint64
	Port         uint16
	Genesis      [32]byte
	Account      [32]byte
	Gateways     [][32]byte
	Revision     uint64
	Expiry       uint64
	CompositeKey []byte
	Signature    []byte
}

// SuffixOf is the route suffix of a key and a label: the first 128 bits of the
// BLAKE2b-256 of a tag, the composite public key and the label (ADR-069
// Amendment 2 §5, GR4). Two sites of one tenant get different suffixes, so they
// cannot be linked from the name, and only the key holder can produce either.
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
// width or length-prefixed. The gateway list must be sorted and unique.
func (d IngressDeclaration) Message() ([]byte, error) {
	if !ValidLabel(d.Label) {
		return nil, fmt.Errorf("%w: label %q", ErrIngressRefused, d.Label)
	}
	if len(d.Gateways) == 0 || len(d.Gateways) > maxGateways {
		return nil, fmt.Errorf("%w: %d gateways", ErrIngressRefused, len(d.Gateways))
	}
	for i := 1; i < len(d.Gateways); i++ {
		if bytes.Compare(d.Gateways[i-1][:], d.Gateways[i][:]) >= 0 {
			return nil, fmt.Errorf("%w: gateways not sorted and unique", ErrIngressRefused)
		}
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
	binary.BigEndian.PutUint16(u2[:], uint16(len(d.Gateways)))
	b.Write(u2[:])
	for _, g := range d.Gateways {
		b.Write(g[:])
	}
	binary.BigEndian.PutUint64(u8[:], d.Revision)
	b.Write(u8[:])
	binary.BigEndian.PutUint64(u8[:], d.Expiry)
	b.Write(u8[:])
	return b.Bytes(), nil
}

// Sign is what the tenant does. It binds the key to the account and the suffix
// before it signs, so the result always passes Verify.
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

// VerifyDeclaration runs the checks that need no chain state (ADR-069 Amendment 2 §3, steps
// 1 to 3). The caller checks steps 4 to 7: the lease, the allowed list, the
// revision and the expiry, against finalized state and the gateway's store.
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

// Listed reports whether this gateway's account is in the declaration.
func (d IngressDeclaration) Listed(gateway [32]byte) bool {
	i := sort.Search(len(d.Gateways), func(i int) bool { return bytes.Compare(d.Gateways[i][:], gateway[:]) >= 0 })
	return i < len(d.Gateways) && d.Gateways[i] == gateway
}

// RevisionStore keeps the last accepted revision per lease on disk. A write is
// atomic (temporary file, fsync, rename), so a restart is never a replay window.
type RevisionStore struct {
	path string
	last map[uint64]uint64
}

// OpenRevisionStore loads the store at path, or starts empty if it does not exist.
func OpenRevisionStore(path string) (*RevisionStore, error) {
	s := &RevisionStore{path: path, last: map[uint64]uint64{}}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]uint64
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("revision store does not decode: %w", err)
	}
	for k, v := range m {
		var lease uint64
		if _, err := fmt.Sscan(k, &lease); err != nil {
			return nil, fmt.Errorf("revision store key %q: %w", k, err)
		}
		s.last[lease] = v
	}
	return s, nil
}

// Accept records a revision for a lease if it is newer than the last accepted,
// and writes the store before it returns.
func (s *RevisionStore) Accept(lease, revision uint64) error {
	if prev, ok := s.last[lease]; ok && revision <= prev {
		return ErrIngressRevision
	}
	next := make(map[string]uint64, len(s.last)+1)
	for k, v := range s.last {
		next[fmt.Sprint(k)] = v
	}
	next[fmt.Sprint(lease)] = revision
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.path, raw); err != nil {
		return err
	}
	s.last[lease] = revision
	return nil
}

// Last returns the last accepted revision of a lease, if any.
func (s *RevisionStore) Last(lease uint64) (uint64, bool) {
	v, ok := s.last[lease]
	return v, ok
}

// Forget drops a lease's entry when the lease ends, so the store does not grow
// without bound (GR6). It writes the store before it returns.
func (s *RevisionStore) Forget(lease uint64) error {
	if _, ok := s.last[lease]; !ok {
		return nil
	}
	next := make(map[string]uint64, len(s.last))
	for k, v := range s.last {
		if k != lease {
			next[fmt.Sprint(k)] = v
		}
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.path, raw); err != nil {
		return err
	}
	delete(s.last, lease)
	return nil
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rev-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The rename is durable only once the directory is synced (GR6 note).
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
