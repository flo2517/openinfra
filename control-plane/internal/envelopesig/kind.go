package envelopesig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"

	"github.com/openinfra/network/internal/walletlogin"
)

// Kind names one content a tenant may put in a mailbox part (ADR-077 Amendment 1 for image
// layers, ADR-068 Amendment 2 for log grants). Each kind has its own domains, so a signature
// made for one kind never verifies as another, and the frame layout is the same for all.
type Kind struct {
	// FrameDomain is the NUL-terminated domain of the frame signature.
	FrameDomain string
	// PutDomain is the NUL-terminated domain of the PUT header signature.
	PutDomain string
}

// ImageLayers is the image-layers kind. Its domains are the ones the layers functions above use.
var ImageLayers = Kind{FrameDomain: LayersFrameDomain, PutDomain: LayersPutDomain}

// LogGrant is the log-grant kind: the tenant's write grant for a lease's logs, sealed to the
// lease's provider. It shares no domain with ImageLayers.
var LogGrant = Kind{
	FrameDomain: "openinfra-log-grant-part-sig-v1\x00",
	PutDomain:   "openinfra-log-grant-put-v1\x00",
}

// FrameMessage is what the consumer signs in a frame of this kind:
//
//	FrameDomain || genesis || lease_id (LE u64) || not_after (LE u64) || sha256(sealed)
func (k Kind) FrameMessage(genesis [32]byte, leaseID, notAfter uint64, sealed []byte) []byte {
	inner := sha256.Sum256(sealed)
	message := make([]byte, 0, len(k.FrameDomain)+32+8+8+32)
	message = append(message, k.FrameDomain...)
	message = append(message, genesis[:]...)
	message = binary.LittleEndian.AppendUint64(message, leaseID)
	message = binary.LittleEndian.AppendUint64(message, notAfter)
	return append(message, inner[:]...)
}

// SignFrame builds an Ed25519 frame of this kind for the lease.
func (k Kind) SignFrame(key ed25519.PrivateKey, genesis [32]byte, leaseID, notAfter uint64, sealed []byte) []byte {
	signature := ed25519.Sign(key, k.FrameMessage(genesis, leaseID, notAfter, sealed))
	return FrameWithSignature(walletlogin.SchemeEd25519, signature, notAfter, sealed)
}

// VerifyFrame checks a frame of this kind against the lease's consumer and returns not_after
// and the sealed part. Ed25519 and Sr25519 only; it returns false for anything else.
func (k Kind) VerifyFrame(genesis [32]byte, leaseID uint64, frame []byte, consumer [32]byte) (uint64, []byte, bool) {
	scheme, signature, notAfter, sealed, err := SplitLayersFrame(frame)
	if err != nil {
		return 0, nil, false
	}
	if scheme != walletlogin.SchemeEd25519 && scheme != walletlogin.SchemeSr25519 {
		return 0, nil, false
	}
	message := k.FrameMessage(genesis, leaseID, notAfter, sealed)
	if !walletlogin.VerifySignature(scheme, consumer, message, signature) {
		return 0, nil, false
	}
	return notAfter, sealed, true
}

// PutDigest is the PUT's signed digest of this kind:
//
//	sha256(PutDomain || genesis || lease_id (LE u64) || sha256(frame))
func (k Kind) PutDigest(genesis [32]byte, leaseID uint64, frame []byte) [32]byte {
	inner := sha256.Sum256(frame)
	h := sha256.New()
	h.Write([]byte(k.PutDomain))
	h.Write(genesis[:])
	var leaseIDBytes [8]byte
	binary.LittleEndian.PutUint64(leaseIDBytes[:], leaseID)
	h.Write(leaseIDBytes[:])
	h.Write(inner[:])
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

// SignPut signs a PUT of this kind and returns the wire shape (scheme tag 0 ++ signature).
func (k Kind) SignPut(key ed25519.PrivateKey, genesis [32]byte, leaseID uint64, frame []byte) []byte {
	digest := k.PutDigest(genesis, leaseID, frame)
	signature := ed25519.Sign(key, digest[:])
	wire := make([]byte, 0, SignatureLen)
	wire = append(wire, byte(walletlogin.SchemeEd25519))
	return append(wire, signature...)
}

// VerifyPut checks a PUT's header signature of this kind against the lease's consumer.
func (k Kind) VerifyPut(genesis [32]byte, leaseID uint64, frame []byte, consumer [32]byte, signature []byte) bool {
	if len(signature) != SignatureLen {
		return false
	}
	scheme := walletlogin.Scheme(signature[0])
	if scheme != walletlogin.SchemeEd25519 && scheme != walletlogin.SchemeSr25519 {
		return false
	}
	digest := k.PutDigest(genesis, leaseID, frame)
	return walletlogin.VerifySignature(scheme, consumer, digest[:], signature[1:])
}
