package observationbatch

import (
	"encoding/binary"
	"fmt"
)

// The sealed form as bytes (ADR-053 Amendment 4, choice 1): the header, the
// envelope, the digest and the signature, in a fixed little-endian layout that the
// reader parses before any check. It carries no chain link of its own: the link is
// inside the encrypted plaintext.
//
//	"OISB" | version u8 (2) | lease u64 | stream u8 | first u64 | last u64 |
//	segment id (16) | predecessor flag u8 | predecessor segment (16) | predecessor head (32) |
//	envelope_len u32 | envelope | digest (32) | signature_len u32 | signature

var sealedMagic = []byte("OISB")

const (
	sealedVersion = 2
	// MaxEnvelopeBytes bounds an envelope: the plaintext limit plus the HPKE
	// encapsulation and tag, with room to spare.
	MaxEnvelopeBytes = MaxPlaintextBytes + 64*1024
	// MaxSignatureBytes bounds a composite signature (ML-DSA-87 plus Ed25519 is under 8 KiB).
	MaxSignatureBytes = 8 * 1024
)

// MarshalSealed encodes a sealed batch.
func MarshalSealed(s Sealed) ([]byte, error) {
	if len(s.Envelope) > MaxEnvelopeBytes || len(s.Signature) > MaxSignatureBytes {
		return nil, fmt.Errorf("%w: sealed batch exceeds a size limit", ErrMalformed)
	}
	out := make([]byte, 0, 4+1+8+1+8+8+16+1+16+32+4+len(s.Envelope)+32+4+len(s.Signature))
	out = append(out, sealedMagic...)
	out = append(out, sealedVersion)
	out = binary.LittleEndian.AppendUint64(out, s.Header.LeaseID)
	out = append(out, byte(s.Header.Stream))
	out = binary.LittleEndian.AppendUint64(out, s.Header.FirstSequence)
	out = binary.LittleEndian.AppendUint64(out, s.Header.LastSequence)
	out = append(out, s.Header.Segment.ID[:]...)
	if p := s.Header.Segment.Predecessor; p != nil {
		out = append(out, 1)
		out = append(out, p.Segment[:]...)
		out = append(out, p.Head[:]...)
	} else {
		out = append(out, 0)
		out = append(out, make([]byte, 16+32)...)
	}
	out = binary.LittleEndian.AppendUint32(out, uint32(len(s.Envelope)))
	out = append(out, s.Envelope...)
	out = append(out, s.Digest[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(s.Signature)))
	return append(out, s.Signature...), nil
}

// UnmarshalSealed decodes a sealed batch, refusing any other version, any length
// that overruns the input, and trailing bytes.
func UnmarshalSealed(b []byte) (Sealed, error) {
	r := sealedReader{b: b}
	magic := r.take(len(sealedMagic))
	if r.err != nil || string(magic) != string(sealedMagic) {
		return Sealed{}, fmt.Errorf("%w: not a sealed observation batch", ErrMalformed)
	}
	if v := r.take(1); r.err != nil || v[0] != sealedVersion {
		return Sealed{}, fmt.Errorf("%w: unsupported sealed batch version", ErrMalformed)
	}
	var s Sealed
	s.Header.LeaseID = r.u64()
	s.Header.Stream = Stream(r.take(1)[0])
	s.Header.FirstSequence = r.u64()
	s.Header.LastSequence = r.u64()
	copy(s.Header.Segment.ID[:], r.take(16))
	flag := r.take(1)
	var predecessorSegment [16]byte
	var predecessorHead [32]byte
	copy(predecessorSegment[:], r.take(16))
	copy(predecessorHead[:], r.take(32))
	if r.err != nil {
		return Sealed{}, fmt.Errorf("%w: truncated sealed batch", ErrMalformed)
	}
	switch flag[0] {
	case 0:
		if predecessorSegment != ([16]byte{}) || predecessorHead != ([32]byte{}) {
			return Sealed{}, fmt.Errorf("%w: predecessor bytes without a predecessor", ErrMalformed)
		}
	case 1:
		s.Header.Segment.Predecessor = &Predecessor{Segment: predecessorSegment, Head: predecessorHead}
	default:
		return Sealed{}, fmt.Errorf("%w: predecessor flag is not 0 or 1", ErrMalformed)
	}
	envelopeLen := r.u32()
	if envelopeLen > MaxEnvelopeBytes {
		return Sealed{}, fmt.Errorf("%w: envelope exceeds its size limit", ErrMalformed)
	}
	s.Envelope = append([]byte(nil), r.take(int(envelopeLen))...)
	copy(s.Digest[:], r.take(32))
	signatureLen := r.u32()
	if signatureLen > MaxSignatureBytes {
		return Sealed{}, fmt.Errorf("%w: signature exceeds its size limit", ErrMalformed)
	}
	s.Signature = append([]byte(nil), r.take(int(signatureLen))...)
	if r.err != nil {
		return Sealed{}, fmt.Errorf("%w: truncated sealed batch", ErrMalformed)
	}
	if len(r.b) != 0 {
		return Sealed{}, fmt.Errorf("%w: trailing bytes after the sealed batch", ErrMalformed)
	}
	return s, nil
}

// sealedReader reads fixed fields and records the first overrun, so a short input
// is refused once rather than checked at every step.
type sealedReader struct {
	b   []byte
	err error
}

func (r *sealedReader) take(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.b) {
		r.err = ErrMalformed
		return make([]byte, max(n, 0))
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *sealedReader) u64() uint64 { return binary.LittleEndian.Uint64(r.take(8)) }
func (r *sealedReader) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }
