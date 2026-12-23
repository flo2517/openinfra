package tenantdbkeys

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/blake2b"
)

// GroupIDLossNote says what is lost if the tenant loses the group id. It is shown once, when the group
// is created, and again when the file is missing.
const GroupIDLossNote = "The group id is the key of this database's write record. Without it the " +
	"record cannot be found again: the database can no longer be fenced against an old writer, and a " +
	"new group has to be created with a new id. Keep the file (group_id) in a safe place."

// NewGroupID draws a fresh random 32-byte group id from the system's entropy source. The tenant calls
// it once, when the group is created, and keeps the result.
func NewGroupID() ([32]byte, error) {
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return id, fmt.Errorf("tenantdbkeys: group id: %w", err)
	}
	return CheckGroupID(id[:])
}

// WriteGroupID keeps the group id in dir as group_id (0600). It never overwrites an existing file: a
// group id is written once.
func WriteGroupID(dir string, id [32]byte) error {
	if _, err := CheckGroupID(id[:]); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("tenantdbkeys: directory: %w", err)
	}
	return writeNew(filepath.Join(dir, "group_id"), id[:], 0o600)
}

// ReadGroupID reads the kept group id. A missing file returns an error that carries GroupIDLossNote.
func ReadGroupID(dir string) ([32]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, "group_id"))
	if err != nil {
		return [32]byte{}, fmt.Errorf("tenantdbkeys: the group id is not readable: %w. %s", err, GroupIDLossNote)
	}
	return CheckGroupID(data)
}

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
