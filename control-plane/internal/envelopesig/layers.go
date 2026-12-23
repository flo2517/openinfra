package envelopesig

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"

	"github.com/openinfra/network/internal/walletlogin"
)

// The image-layers part (ADR-077 Amendment 1, LY1 and LY2). A layer part is
// stored on the mailbox as an outer frame, in clear around the sealed part:
//
//	scheme (1: 0 = Ed25519, 1 = Sr25519) ++ signature (64, by the lease's consumer)
//	  ++ not_after (u64 LE) ++ sealed part
//
// The scheme byte names the signature's type (LY5), so a consumer whose account is
// Sr25519 can deliver a part, as it can a spec envelope. The frame signature is over
// the raw message below. It names the kind by its domain, so a spec envelope's
// signature never verifies as a layer part, and the reverse. The Agent checks the same bytes in agent-chain
// (image_layers_part::open_signed); the shared vector
// provider-agent/crates/agent-chain/testdata/image-layers-frame.json holds one
// frame both sides check.
//
// The PUT carries the usual consumer signature header (the wire shape of
// SignatureHeader), over a digest that names the layers kind by LayersPutDomain.
// not_after is read in clear, so the mailbox can apply its replacement rule
// without opening the part.

// LayersFrameDomain is the NUL-terminated domain of the frame signature.
const LayersFrameDomain = "openinfra-image-layers-part-sig-v1\x00"

// LayersPutDomain is the NUL-terminated domain of the PUT header signature.
const LayersPutDomain = "openinfra-image-layers-put-v1\x00"

// LayersFrameHeaderLen is the frame's clear header: the scheme byte, the signature and not_after.
const LayersFrameHeaderLen = 1 + 64 + 8

// ErrLayersFrame reports a frame too short to hold its header and a sealed part.
var ErrLayersFrame = errors.New("envelopesig: the layer part frame is shorter than its header")

// LayersFrameMessage is what the consumer signs in a layer part's frame:
//
//	LayersFrameDomain || genesis || lease_id (LE u64) || not_after (LE u64) || sha256(sealed)
//
// The sealed part is bound by its hash, and the genesis and lease id by value.
func LayersFrameMessage(genesis [32]byte, leaseID, notAfter uint64, sealed []byte) []byte {
	return ImageLayers.FrameMessage(genesis, leaseID, notAfter, sealed)
}

// SignLayersFrame builds an Ed25519 frame for the lease: the consumer's signature,
// the clear not_after, and the sealed part. The tenant side signs with this.
func SignLayersFrame(key ed25519.PrivateKey, genesis [32]byte, leaseID, notAfter uint64, sealed []byte) []byte {
	return ImageLayers.SignFrame(key, genesis, leaseID, notAfter, sealed)
}

// FrameWithSignature assembles a frame from a signature made over LayersFrameMessage
// by the consumer's key of the given scheme. The tenant side uses it for Sr25519 accounts.
func FrameWithSignature(scheme walletlogin.Scheme, signature []byte, notAfter uint64, sealed []byte) []byte {
	frame := make([]byte, 0, LayersFrameHeaderLen+len(sealed))
	frame = append(frame, byte(scheme))
	frame = append(frame, signature...)
	frame = binary.LittleEndian.AppendUint64(frame, notAfter)
	return append(frame, sealed...)
}

// SplitLayersFrame reads a frame's clear header: the scheme, the signature,
// not_after and the sealed part. It does not verify anything.
func SplitLayersFrame(frame []byte) (scheme walletlogin.Scheme, signature []byte, notAfter uint64, sealed []byte, err error) {
	if len(frame) <= LayersFrameHeaderLen {
		return 0, nil, 0, nil, ErrLayersFrame
	}
	scheme = walletlogin.Scheme(frame[0])
	signature = frame[1:65]
	notAfter = binary.LittleEndian.Uint64(frame[65:LayersFrameHeaderLen])
	return scheme, signature, notAfter, frame[LayersFrameHeaderLen:], nil
}

// VerifyLayersFrame checks a frame's signature against the lease's consumer and
// returns not_after and the sealed part. Ed25519 and Sr25519 only (ADR-048); any
// other scheme byte is refused. It returns false for anything malformed or
// unverifiable, and never panics.
func VerifyLayersFrame(genesis [32]byte, leaseID uint64, frame []byte, consumer [32]byte) (uint64, []byte, bool) {
	return ImageLayers.VerifyFrame(genesis, leaseID, frame, consumer)
}

func layersPutDigest(genesis [32]byte, leaseID uint64, frame []byte) [32]byte {
	return ImageLayers.PutDigest(genesis, leaseID, frame)
}

// SignLayersPut signs a layers PUT with the consumer's key and returns the wire
// shape (scheme tag 0 ++ 64-byte signature).
func SignLayersPut(key ed25519.PrivateKey, genesis [32]byte, leaseID uint64, frame []byte) []byte {
	return ImageLayers.SignPut(key, genesis, leaseID, frame)
}

// VerifyLayersPut checks a layers PUT's header signature against the lease's
// consumer. Same shape rules as Verify; a spec PUT's signature never verifies here.
func VerifyLayersPut(genesis [32]byte, leaseID uint64, frame []byte, consumer [32]byte, signature []byte) bool {
	return ImageLayers.VerifyPut(genesis, leaseID, frame, consumer, signature)
}
