// Package specdomain is the spec commitment (ADR-045 Amendment 6). The domain comes from
// the spec's own top-level fields: a spec that carries a must-understand field (17 image
// layers, 18 serverless function block, 19 database block) commits under the v3 domain,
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
)

// MustUnderstandFields switch a spec to v3. Keep equal to MUST_UNDERSTAND_FIELDS in agent-chain.
var MustUnderstandFields = []protowire.Number{17, 18, 19}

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

// Commitment returns sha256(domain || specBytes) for the domain the spec's own fields
// select. payloadOffset is where the proto starts: the salt prefix length for the pinned
// form, 0 for a bare proto. A payload that does not scan has no commitment.
func Commitment(specBytes []byte, payloadOffset int) ([32]byte, error) {
	if payloadOffset < 0 || payloadOffset > len(specBytes) {
		return [32]byte{}, errors.New("specdomain: the spec is shorter than its salt prefix")
	}
	fields, err := TopLevelFields(specBytes[payloadOffset:])
	if err != nil {
		return [32]byte{}, fmt.Errorf("specdomain: the payload does not scan: %w", err)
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
func Admit(specBytes []byte, payloadOffset int, supported []protowire.Number) error {
	if payloadOffset < 0 || payloadOffset > len(specBytes) {
		return errors.New("specdomain: the spec is shorter than its salt prefix")
	}
	fields, err := TopLevelFields(specBytes[payloadOffset:])
	if err != nil {
		return fmt.Errorf("specdomain: the payload does not scan: %w", err)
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

func contains(list []protowire.Number, f protowire.Number) bool {
	for _, s := range list {
		if s == f {
			return true
		}
	}
	return false
}
