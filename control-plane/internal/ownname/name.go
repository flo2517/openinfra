// Package ownname holds the pure rules of a customer's own domain name for a
// public site (ADR-082 Amendment 1): the canonical form of a full name, the
// record hash, the reading of the TXT set, and the agreement of resolvers.
// It does no network I/O; the resolvers are an input.
package ownname

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// RecordTag is the first input of the record hash (ADR-082 Amendment 1, decision 3).
const RecordTag = "openinfra/own-domain-record/v1"

// RecordPrefix is the exact start of a record string: "v=oi4 h=" then 64
// lower-case hex digits and nothing else.
const RecordPrefix = "v=oi4 h="

const (
	// maxFullNameBytes: "_openinfra." plus the full name must fit in one DNS name of 253 bytes.
	maxFullNameBytes = 242
	maxLabelBytes    = 63
	// CompositeKeyLen is the composite public key: Ed25519 (32) plus ML-DSA-65 (1952), ADR-050.
	CompositeKeyLen = 1984
)

var (
	// ErrNonCanonical is returned for a full name that is not in canonical form.
	// Such a name is refused, never corrected (ADR-082 Amendment 1).
	ErrNonCanonical = errors.New("ownname: full name is not in canonical form")
)

// ValidateFullName accepts a full name only in canonical form: lower-case ASCII
// letters, digits and hyphens; no leading or trailing hyphen in a label; labels of
// 1 to 63 bytes; no final dot; at most 242 bytes (so the record name fits in 253);
// at least two labels; the last label is not all digits.
func ValidateFullName(name string) error {
	if name == "" || len(name) > maxFullNameBytes || strings.HasSuffix(name, ".") {
		return ErrNonCanonical
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return ErrNonCanonical
	}
	if allDigits(labels[len(labels)-1]) {
		return ErrNonCanonical // a dotted-quad such as 192.168.1.1 is not a site name
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > maxLabelBytes {
			return ErrNonCanonical
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return ErrNonCanonical
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return ErrNonCanonical
			}
		}
	}
	return nil
}

// RecordHash is h of ADR-082 Amendment 1, decision 3:
// BLAKE2b-256 over the tag, the chain's genesis hash (32 bytes), the full name with
// its length first (u16, big endian), the BLAKE2b-256 of the customer's composite
// public key (both halves), and the salt (32 bytes).
func RecordHash(genesis [32]byte, fullName string, compositeKey []byte, salt [32]byte) ([32]byte, error) {
	var out [32]byte
	if err := ValidateFullName(fullName); err != nil {
		return out, err
	}
	if len(compositeKey) != CompositeKeyLen {
		return out, ErrKeyLength
	}
	keyDigest := blake2b.Sum256(compositeKey)
	h, _ := blake2b.New256(nil) // 256-bit output, no key: cannot fail
	h.Write([]byte(RecordTag))
	h.Write(genesis[:])
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(fullName)))
	h.Write(n[:])
	h.Write([]byte(fullName))
	h.Write(keyDigest[:])
	h.Write(salt[:])
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ErrKeyLength is returned when the composite public key is not CompositeKeyLen bytes.
var ErrKeyLength = errors.New("ownname: composite public key has the wrong length")

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// RecordString is the exact TXT string for h.
func RecordString(h [32]byte) string {
	return RecordPrefix + hex.EncodeToString(h[:])
}

// HasRecord reports whether one of the TXT records at the record name is exactly
// RecordString(want). records holds the TXT records of the name; each record is its
// pieces, which are joined with nothing between them (ADR-082 Amendment 1, precisions).
// Every other string in the set is ignored, never refused, so one match is enough.
func HasRecord(records [][]string, want [32]byte) bool {
	target := RecordString(want)
	for _, pieces := range records {
		if strings.Join(pieces, "") == target {
			return true
		}
	}
	return false
}
