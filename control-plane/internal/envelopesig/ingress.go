package envelopesig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"

	"github.com/openinfra/network/internal/walletlogin"
)

// IngressDeclaration is the tenant's declaration-route kind (ADR-069 Amendment 5, section 3a):
// a declaration sealed to the lease's Agent and carried on /envelopes/{lease_id}/ingress/{slot}.
// Its PUT signature uses the kind's own domain, so a signature made for any other kind never
// verifies as this one.
var IngressDeclaration = Kind{
	FrameDomain: "openinfra-ingress-declaration-part-sig-v1\x00",
	PutDomain:   "openinfra-ingress-declaration-put-v1\x00",
}

// IngressSlots is the number of declaration slots of a lease (section 3a: at most four).
const IngressSlots = 4

// IngressFrameHeaderLen is the fixed part of an ingress frame:
// scheme (1) || signature (64) || slot (1) || revision (8, LE) || not_after (8, LE).
const IngressFrameHeaderLen = 1 + 64 + 1 + 8 + 8

// IngressFrame is a parsed ingress frame. The slot and the revision are inside the signed
// bytes, so a frame cannot be moved to another slot or lease, and a later revision of the
// same slot is the only way to replace it.
type IngressFrame struct {
	Slot     uint8
	Revision uint64
	NotAfter uint64
	Sealed   []byte
}

// IngressFrameMessage is what the consumer signs in an ingress frame:
//
//	IngressDeclaration.FrameDomain || genesis || lease_id (LE u64) || slot (1) ||
//	revision (LE u64) || not_after (LE u64) || sha256(sealed)
func IngressFrameMessage(genesis [32]byte, leaseID uint64, slot uint8, revision, notAfter uint64, sealed []byte) []byte {
	inner := sha256.Sum256(sealed)
	message := make([]byte, 0, len(IngressDeclaration.FrameDomain)+32+8+1+8+8+32)
	message = append(message, IngressDeclaration.FrameDomain...)
	message = append(message, genesis[:]...)
	message = binary.LittleEndian.AppendUint64(message, leaseID)
	message = append(message, slot)
	message = binary.LittleEndian.AppendUint64(message, revision)
	message = binary.LittleEndian.AppendUint64(message, notAfter)
	return append(message, inner[:]...)
}

// SignIngressFrame builds an Ed25519 ingress frame for the lease's slot.
func SignIngressFrame(key ed25519.PrivateKey, genesis [32]byte, leaseID uint64, slot uint8, revision, notAfter uint64, sealed []byte) []byte {
	signature := ed25519.Sign(key, IngressFrameMessage(genesis, leaseID, slot, revision, notAfter, sealed))
	frame := make([]byte, 0, IngressFrameHeaderLen+len(sealed))
	frame = append(frame, byte(walletlogin.SchemeEd25519))
	frame = append(frame, signature...)
	frame = append(frame, slot)
	frame = binary.LittleEndian.AppendUint64(frame, revision)
	frame = binary.LittleEndian.AppendUint64(frame, notAfter)
	return append(frame, sealed...)
}

// ingressSealDomain separates the sealed declaration from every other seal (section 3a).
const ingressSealDomain = "openinfra/ingress-declaration-seal/v1\x00"

// IngressSealInfo is the info a declaration is sealed with: the domain, the genesis, the lease
// and the slot. The Agent opens it with the same bytes (agent-chain ingress_slots::seal_info).
func IngressSealInfo(genesis [32]byte, leaseID uint64, slot uint8) []byte {
	info := make([]byte, 0, len(ingressSealDomain)+32+8+1)
	info = append(info, ingressSealDomain...)
	info = append(info, genesis[:]...)
	info = binary.LittleEndian.AppendUint64(info, leaseID)
	return append(info, slot)
}

// ParseIngressFrame reads the header of an ingress frame without checking its signature.
func ParseIngressFrame(frame []byte) (scheme walletlogin.Scheme, signature []byte, parsed IngressFrame, ok bool) {
	if len(frame) <= IngressFrameHeaderLen {
		return 0, nil, IngressFrame{}, false
	}
	scheme = walletlogin.Scheme(frame[0])
	signature = frame[1:65]
	parsed = IngressFrame{
		Slot:     frame[65],
		Revision: binary.LittleEndian.Uint64(frame[66:74]),
		NotAfter: binary.LittleEndian.Uint64(frame[74:82]),
		Sealed:   frame[IngressFrameHeaderLen:],
	}
	return scheme, signature, parsed, true
}

// VerifyIngressFrame checks an ingress frame against the lease's consumer and returns its
// fields. Ed25519 and Sr25519 only; revision 0 is refused, so the first revision is 1.
func VerifyIngressFrame(genesis [32]byte, leaseID uint64, consumer [32]byte, frame []byte) (IngressFrame, bool) {
	scheme, signature, parsed, ok := ParseIngressFrame(frame)
	if !ok || parsed.Revision == 0 {
		return IngressFrame{}, false
	}
	if scheme != walletlogin.SchemeEd25519 && scheme != walletlogin.SchemeSr25519 {
		return IngressFrame{}, false
	}
	message := IngressFrameMessage(genesis, leaseID, parsed.Slot, parsed.Revision, parsed.NotAfter, parsed.Sealed)
	if !walletlogin.VerifySignature(scheme, consumer, message, signature) {
		return IngressFrame{}, false
	}
	return parsed, true
}
