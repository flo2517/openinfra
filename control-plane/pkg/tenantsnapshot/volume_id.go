package tenantsnapshot

import "crypto/sha256"

// volumeIDPrefix is the domain prefix of a snapshot order's volume id (ADR-057
// Amendment 4). The Agent computes the same value: sha256 of this prefix and the
// Cinder volume UUID text. The shared vectors are sdk/vectors/snapshot-volume-id.json.
const volumeIDPrefix = "openinfra-volume-id-v1\x00"

// VolumeID returns the order's volume id for a Cinder volume UUID.
func VolumeID(volumeUUID string) [32]byte {
	h := sha256.New()
	h.Write([]byte(volumeIDPrefix))
	h.Write([]byte(volumeUUID))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
