package tenantclient

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/google/uuid"
)

// SaltInfoPrefix labels the derived spec salt (ADR-062 §7, ADR-045 Amendment 4).
// The label ends with a NUL byte like every other domain label in the project.
// The salt is HKDF-SHA256(seed, SaltInfoPrefix || genesis || len(workload_id) ||
// workload_id), so it is reproducible from the key alone and never has to be
// stored, in Terraform state or elsewhere. A retry with the same key, chain and
// workload id yields the same spec bytes, and so the same commitment (ADR-038 §2).
const SaltInfoPrefix = "openinfra-spec-salt-v1\x00"

// DeriveSpecSalt returns the 32-byte spec salt for workloadID under the
// tenant's 32-byte seed on the chain with the given genesis block hash. It is
// HKDF-SHA256 (RFC 5869) with an empty salt, the seed as the input keying
// material, and the info SaltInfoPrefix || genesis || u8(len) || workloadID.
func DeriveSpecSalt(seed []byte, genesis [32]byte, workloadID string) ([]byte, error) {
	if len(seed) != 32 {
		return nil, errors.New("tenantclient: the salt is derived from a 32-byte seed")
	}
	if err := ValidateWorkloadID(workloadID); err != nil {
		return nil, fmt.Errorf("tenantclient: derive the spec salt: %w", err)
	}
	// Only the canonical spelling derives a salt. uuid.Parse accepts upper case,
	// no hyphens, braces and urn:uuid:, and each spelling would give another salt.
	if parsed, err := uuid.Parse(workloadID); err != nil || parsed.String() != workloadID {
		return nil, errors.New("tenantclient: the spec salt needs the canonical lower-case UUID")
	}
	if len(workloadID) > 255 {
		return nil, errors.New("tenantclient: workload id is too long for the salt derivation")
	}
	info := make([]byte, 0, len(SaltInfoPrefix)+32+1+len(workloadID))
	info = append(info, SaltInfoPrefix...)
	info = append(info, genesis[:]...)
	info = append(info, byte(len(workloadID)))
	info = append(info, workloadID...)
	prk := hkdfExtract(nil, seed)
	return hkdfExpand(prk, info, SaltLen), nil
}

// hkdfExtract is RFC 5869 section 2.2 with SHA-256. An empty salt means a
// string of HashLen zero bytes.
func hkdfExtract(salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// hkdfExpand is RFC 5869 section 2.3 for lengths up to 255 hash blocks.
func hkdfExpand(prk, info []byte, length int) []byte {
	var out, previous []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(previous)
		mac.Write(info)
		mac.Write([]byte{counter})
		previous = mac.Sum(nil)
		out = append(out, previous...)
	}
	return out[:length]
}
