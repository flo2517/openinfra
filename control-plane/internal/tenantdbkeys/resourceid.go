package tenantdbkeys

import (
	"bytes"
	"errors"

	"golang.org/x/crypto/blake2b"
)

// DatabaseResourceDomain is the domain of a managed database's on-chain resource id
// (ADR-075 Amendment 2). The Rust side (agent-chain epoch_reader) uses the same bytes.
const DatabaseResourceDomain = "openinfra/managed-database/resource/v1"

// CheckGroupID accepts a group id only when it is 32 bytes and not all zero.
func CheckGroupID(groupID []byte) ([32]byte, error) {
	var id [32]byte
	if len(groupID) != 32 {
		return id, errors.New("the group id is not 32 bytes")
	}
	copy(id[:], groupID)
	if bytes.Equal(id[:], make([]byte, 32)) {
		return id, errors.New("the group id is all zero")
	}
	return id, nil
}

// DatabaseResourceID is blake2b-256 over the domain, the chain's genesis hash and the group id.
func DatabaseResourceID(genesis, groupID [32]byte) [32]byte {
	h, _ := blake2b.New256(nil)
	h.Write([]byte(DatabaseResourceDomain))
	h.Write(genesis[:])
	h.Write(groupID[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
