// Package specdomain is the spec commitment (ADR-045 Amendment 6). The domain comes from
// the spec's own top-level fields: a spec that carries a must-understand field (17 image
// layers, 18 serverless function block, 19 database block, 20 tenant public key) commits under the v3 domain,
// every other spec under v2, so existing hashes do not change. Only the chosen domain is
// computed, and a caller never picks one. The Rust Agent (agent-chain codec.rs) implements
// the same rule and reads the same vectors.
package specdomain

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
)

const (
	DomainV2 = "openinfra-spec-v2\x00"
	DomainV3 = "openinfra-spec-v3\x00"

	// SaltBytes is the fixed salt prefix of the pinned spec form (salt || proto). Both the
	// scan and the decode start after exactly this many bytes; no caller can choose another.
	SaltBytes = 32
)

// MustUnderstandFields switch a spec to v3. Keep equal to MUST_UNDERSTAND_FIELDS in agent-chain.
var MustUnderstandFields = []protowire.Number{14, 17, 18, 19, 20}

// NeedsV3 reports whether any present top-level field is a must-understand field.
func NeedsV3(presentFields []protowire.Number) bool {
	for _, f := range presentFields {
		for _, m := range MustUnderstandFields {
			if f == m {
				return true
			}
		}
	}
	return false
}

// TopLevelFields lists the top-level field numbers of a proto3 payload from its wire bytes.
// Malformed bytes are an error, never skipped.
func TopLevelFields(payload []byte) ([]protowire.Number, error) {
	var out []protowire.Number
	for len(payload) > 0 {
		num, typ, n := protowire.ConsumeTag(payload)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		// Groups are refused, as the Rust scan refuses them: a group-typed field has no
		// place in a proto3 spec, and the two sides must refuse the same bytes.
		if typ == protowire.StartGroupType || typ == protowire.EndGroupType {
			return nil, fmt.Errorf("specdomain: group-typed field %d refused", num)
		}
		payload = payload[n:]
		m := protowire.ConsumeFieldValue(num, typ, payload)
		if m < 0 {
			return nil, protowire.ParseError(m)
		}
		out = append(out, num)
		payload = payload[m:]
	}
	return out, nil
}

// NestedFields lists the field numbers inside every occurrence of the length-delimited field
// outer of a proto3 payload, in order. Malformed bytes, nested or not, are an error.
func NestedFields(payload []byte, outer protowire.Number) ([]protowire.Number, error) {
	var out []protowire.Number
	for len(payload) > 0 {
		num, typ, n := protowire.ConsumeTag(payload)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		if typ == protowire.StartGroupType || typ == protowire.EndGroupType {
			return nil, fmt.Errorf("specdomain: group-typed field %d refused", num)
		}
		payload = payload[n:]
		if num == outer && typ == protowire.BytesType {
			body, k := protowire.ConsumeBytes(payload)
			if k < 0 {
				return nil, protowire.ParseError(k)
			}
			inner, err := TopLevelFields(body)
			if err != nil {
				return nil, err
			}
			out = append(out, inner...)
		}
		m := protowire.ConsumeFieldValue(num, typ, payload)
		if m < 0 {
			return nil, protowire.ParseError(m)
		}
		payload = payload[m:]
	}
	return out, nil
}

// Commitment returns sha256(domain || specBytes) for the domain the spec's own fields
// select. The scan starts after the fixed SaltBytes prefix. A payload that does not scan
// has no commitment.
func Commitment(specBytes []byte) ([32]byte, error) {
	fields, err := scanPinned(specBytes)
	if err != nil {
		return [32]byte{}, err
	}
	domain := DomainV2
	if NeedsV3(fields) {
		domain = DomainV3
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(specBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// Admit is the Agent's field check for a spec whose commitment verified (ADR-045
// Amendment 6). A v2 spec is admitted as before, unknown fields included. A v3 spec is
// admitted only when every must-understand field and every other top-level field is in
// supported.
func Admit(specBytes []byte, supported []protowire.Number) error {
	fields, err := scanPinned(specBytes)
	if err != nil {
		return err
	}
	if !NeedsV3(fields) {
		return nil
	}
	for _, f := range fields {
		if !contains(supported, f) {
			for _, m := range MustUnderstandFields {
				if f == m {
					return fmt.Errorf("unsupported must-understand field %d: refused under spec-v3", f)
				}
			}
		}
	}
	for _, f := range fields {
		if !contains(supported, f) {
			return fmt.Errorf("unknown field %d: refused under spec-v3", f)
		}
	}
	return nil
}

// scanPinned reads the top-level fields after the fixed salt prefix of a pinned spec.
func scanPinned(specBytes []byte) ([]protowire.Number, error) {
	if len(specBytes) < SaltBytes {
		return nil, errors.New("specdomain: the spec is shorter than its salt prefix")
	}
	fields, err := TopLevelFields(specBytes[SaltBytes:])
	if err != nil {
		return nil, fmt.Errorf("specdomain: the payload does not scan: %w", err)
	}
	return fields, nil
}

func contains(list []protowire.Number, f protowire.Number) bool {
	for _, s := range list {
		if s == f {
			return true
		}
	}
	return false
}
