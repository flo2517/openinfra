// Package specdomain picks the spec commitment domain (ADR-045 §2, ADR-058 amendment §1,
// shared v3 rule). A spec that carries any must-understand field (images 17, serverless 18,
// database 19) commits under the v3 domain; every other spec keeps v2, so existing hashes
// do not change. An Agent that does not know v3 computes a different hash and refuses.
package specdomain

import "crypto/sha256"

const (
	DomainV2 = "openinfra-spec-v2\x00"
	DomainV3 = "openinfra-spec-v3\x00"
)

// MustUnderstandFields are the DeployRequest fields whose absence from an old Agent would
// silently drop a block. Keep it equal to MUST_UNDERSTAND_FIELDS in agent-chain.
var MustUnderstandFields = []uint32{17, 18, 19}

// NeedsV3 reports whether any present field is a must-understand field.
func NeedsV3(presentFields []uint32) bool {
	for _, f := range presentFields {
		for _, m := range MustUnderstandFields {
			if f == m {
				return true
			}
		}
	}
	return false
}

// SpecHash returns sha256(domain || spec) for the domain the spec must use.
func SpecHash(spec []byte, presentFields []uint32) [32]byte {
	domain := DomainV2
	if NeedsV3(presentFields) {
		domain = DomainV3
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(spec)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
