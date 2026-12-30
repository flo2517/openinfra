package ownname

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/openinfra/network/internal/compositesig"
)

// Declaration is version 2 of a tenant's declaration for an own-domain name
// (ADR-069 section 8). Its fields are in the order of that section, and the
// encoding is exact: nothing may precede or follow it.
type Declaration struct {
	FullName  string   // field 2: canonical full name (ValidateFullName)
	Salt      [32]byte // field 3
	Lease     uint64   // field 4
	Port      uint16   // field 5
	Genesis   [32]byte // field 6
	Key       []byte   // field 7: the composite public key, CompositeKeyLen bytes
	Gateway   [32]byte // field 8
	Revision  uint64   // field 9
	Expiry    uint64   // field 10
	Signature []byte   // field 11: the composite signature over fields 1 to 10
}

// DeclarationContext is field 1 and the composite signature's context. It is
// DeclarationContextLen bytes, and a version 1 declaration never starts with it.
const (
	DeclarationContext    = "openinfra/declaration/v2"
	DeclarationContextLen = 24
	// SignatureLen is the Composite65 signature (ADR-050): 3373 bytes.
	SignatureLen = 3373
)

// ErrDeclaration is returned for a declaration that is not in the one encoding.
var ErrDeclaration = errors.New("ownname: declaration is not in its one encoding")

// SignedBytes is what the composite signature covers: fields 1 to 10, concatenated
// in order, with no separator and no length in front of field 1.
func (d Declaration) SignedBytes() ([]byte, error) {
	if err := ValidateFullName(d.FullName); err != nil {
		return nil, err
	}
	if len(d.Key) != CompositeKeyLen {
		return nil, ErrKeyLength
	}
	var b bytes.Buffer
	b.WriteString(DeclarationContext)                           // 1
	binary.Write(&b, binary.BigEndian, uint16(len(d.FullName))) // 2: length, then the name
	b.WriteString(d.FullName)
	b.Write(d.Salt[:])                             // 3
	binary.Write(&b, binary.BigEndian, d.Lease)    // 4
	binary.Write(&b, binary.BigEndian, d.Port)     // 5
	b.Write(d.Genesis[:])                          // 6
	b.Write(d.Key)                                 // 7
	b.Write(d.Gateway[:])                          // 8
	binary.Write(&b, binary.BigEndian, d.Revision) // 9
	binary.Write(&b, binary.BigEndian, d.Expiry)   // 10
	return b.Bytes(), nil
}

// Verify checks the composite signature over SignedBytes. The context passed to the
// composite signature (ADR-050) is DeclarationContext, the same 24 bytes that field 1
// carries, so the context is in the signed message and is also the signature context.
func (d Declaration) Verify() error {
	msg, err := d.SignedBytes()
	if err != nil {
		return err
	}
	return compositesig.Verify(d.Key, DeclarationContext, msg, d.Signature)
}

// Encode returns the sealed declaration: the signed bytes, then the signature.
func (d Declaration) Encode() ([]byte, error) {
	if len(d.Signature) != SignatureLen {
		return nil, ErrDeclaration
	}
	signed, err := d.SignedBytes()
	if err != nil {
		return nil, err
	}
	return append(signed, d.Signature...), nil
}

// Decode reads the one encoding and refuses anything else: a wrong context, a name
// that is not canonical, a key or signature of the wrong length, or trailing bytes.
func Decode(p []byte) (Declaration, error) {
	var d Declaration
	off := 0
	take := func(n int) ([]byte, bool) {
		if off+n > len(p) {
			return nil, false
		}
		b := p[off : off+n]
		off += n
		return b, true
	}
	ctx, ok := take(DeclarationContextLen)
	if !ok || string(ctx) != DeclarationContext {
		return d, ErrDeclaration
	}
	nl, ok := take(2)
	if !ok {
		return d, ErrDeclaration
	}
	nameBytes, ok := take(int(binary.BigEndian.Uint16(nl)))
	if !ok {
		return d, ErrDeclaration
	}
	d.FullName = string(nameBytes)
	if ValidateFullName(d.FullName) != nil {
		return d, ErrDeclaration
	}
	read := func(dst []byte) bool {
		b, ok := take(len(dst))
		if ok {
			copy(dst, b)
		}
		return ok
	}
	if !read(d.Salt[:]) {
		return d, ErrDeclaration
	}
	lease, ok := take(8)
	if !ok {
		return d, ErrDeclaration
	}
	d.Lease = binary.BigEndian.Uint64(lease)
	port, ok := take(2)
	if !ok {
		return d, ErrDeclaration
	}
	d.Port = binary.BigEndian.Uint16(port)
	if !read(d.Genesis[:]) {
		return d, ErrDeclaration
	}
	key, ok := take(CompositeKeyLen)
	if !ok {
		return d, ErrDeclaration
	}
	d.Key = append([]byte(nil), key...)
	if !read(d.Gateway[:]) {
		return d, ErrDeclaration
	}
	rev, ok := take(8)
	if !ok {
		return d, ErrDeclaration
	}
	d.Revision = binary.BigEndian.Uint64(rev)
	exp, ok := take(8)
	if !ok {
		return d, ErrDeclaration
	}
	d.Expiry = binary.BigEndian.Uint64(exp)
	sig, ok := take(SignatureLen)
	if !ok || off != len(p) {
		return d, ErrDeclaration // short, or trailing bytes after the signature
	}
	d.Signature = append([]byte(nil), sig...)
	return d, nil
}

// RecordHashOf is the record hash of the declaration (ADR-082 Amendment 1). It is the
// declaration's identity (DN19): a renewal keeps the same salt and name, so it keeps h.
func (d Declaration) RecordHashOf(genesis [32]byte) ([32]byte, error) {
	return RecordHash(genesis, d.FullName, d.Key, d.Salt)
}
