package gateway

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
)

// The sealed declaration payload (ADR-069 Amendment 5, section 3a), one exact encoding:
//
//	version (1, = 1)
//	label_len (1) || label
//	suffix (16)
//	lease (u64 BE) || port (u16 BE)
//	genesis (32) || account (32) || gateway (32)
//	revision (u64 BE) || expiry (u64 BE)
//	composite_key_len (u16 BE) || composite_key   (Composite65 only)
//	signature_len (u16 BE) || signature
//
// Nothing may follow the last field. The composite signature covers Message, not these bytes, so
// the encoding is checked by an exact decode, and the frame signature covers the sealed bytes as they
// are. Only the Composite65 parameter set is accepted, which keeps the largest declaration under the
// 8 KiB frame limit with room to spare.
const PayloadVersion = 1

// MaxDeclarationPayloadBytes bounds a payload: the largest Composite65 declaration with a 63-byte label.
const MaxDeclarationPayloadBytes = 1 + 1 + 63 + suffixLen + 8 + 2 + 32*3 + 8 + 8 + 2 + 1984 + 2 + 3373

// ErrPayload reports a payload that is not in the one encoding.
var ErrPayload = errors.New("gateway: the declaration payload is not in its one encoding")

// EncodeDeclarationPayload encodes a declaration in the one exact encoding above.
func EncodeDeclarationPayload(d IngressDeclaration) ([]byte, error) {
	if !ValidLabel(d.Label) {
		return nil, fmt.Errorf("%w: label %q", ErrPayload, d.Label)
	}
	set, err := compositesig.ParamSetOfPublicKey(d.CompositeKey)
	if err != nil || set != compositesig.Composite65 {
		return nil, fmt.Errorf("%w: only the Composite65 key is accepted", ErrPayload)
	}
	if len(d.Signature) != set.SignatureSize() {
		return nil, fmt.Errorf("%w: signature length %d", ErrPayload, len(d.Signature))
	}
	var b bytes.Buffer
	b.WriteByte(PayloadVersion)
	b.WriteByte(byte(len(d.Label)))
	b.WriteString(d.Label)
	b.Write(d.Suffix[:])
	writeU64(&b, d.Lease)
	writeU16(&b, d.Port)
	b.Write(d.Genesis[:])
	b.Write(d.Account[:])
	b.Write(d.Gateway[:])
	writeU64(&b, d.Revision)
	writeU64(&b, d.Expiry)
	writeU16(&b, uint16(len(d.CompositeKey)))
	b.Write(d.CompositeKey)
	writeU16(&b, uint16(len(d.Signature)))
	b.Write(d.Signature)
	if b.Len() > MaxDeclarationPayloadBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrPayload, b.Len())
	}
	return b.Bytes(), nil
}

// DecodeDeclarationPayload reads a payload in the one encoding and refuses anything else.
func DecodeDeclarationPayload(p []byte) (IngressDeclaration, error) {
	var d IngressDeclaration
	if len(p) > MaxDeclarationPayloadBytes {
		return d, ErrPayload
	}
	r := &payloadReader{buf: p}
	if r.u8() != PayloadVersion {
		return d, ErrPayload
	}
	n := int(r.u8())
	d.Label = string(r.take(n))
	copy(d.Suffix[:], r.take(suffixLen))
	d.Lease = r.u64()
	d.Port = r.u16()
	copy(d.Genesis[:], r.take(32))
	copy(d.Account[:], r.take(32))
	copy(d.Gateway[:], r.take(32))
	d.Revision = r.u64()
	d.Expiry = r.u64()
	d.CompositeKey = r.take(int(r.u16()))
	d.Signature = r.take(int(r.u16()))
	if r.bad || r.off != len(p) {
		return IngressDeclaration{}, ErrPayload
	}
	if !ValidLabel(d.Label) {
		return IngressDeclaration{}, ErrPayload
	}
	set, err := compositesig.ParamSetOfPublicKey(d.CompositeKey)
	if err != nil || set != compositesig.Composite65 || len(d.Signature) != set.SignatureSize() {
		return IngressDeclaration{}, ErrPayload
	}
	return d, nil
}

type payloadReader struct {
	buf []byte
	off int
	bad bool
}

func (r *payloadReader) take(n int) []byte {
	if r.bad || n < 0 || r.off+n > len(r.buf) {
		r.bad = true
		return nil
	}
	out := r.buf[r.off : r.off+n]
	r.off += n
	return out
}

func (r *payloadReader) u8() byte {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *payloadReader) u16() uint16 {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *payloadReader) u64() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func writeU16(b *bytes.Buffer, v uint16) {
	var x [2]byte
	binary.BigEndian.PutUint16(x[:], v)
	b.Write(x[:])
}

func writeU64(b *bytes.Buffer, v uint64) {
	var x [8]byte
	binary.BigEndian.PutUint64(x[:], v)
	b.Write(x[:])
}
