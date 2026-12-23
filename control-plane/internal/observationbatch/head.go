package observationbatch

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
)

// A signed head (ADR-053 OW1b, SG4) says that the Agent was alive at a finalized block height,
// and what it had recorded then. It is outside the batch chain: it never takes a sequence
// number, and it has its own signature domain, so a batch never verifies as a head and a head
// never verifies as a batch. The Rust writer is the twin of this file (observation_head.rs).
const (
	HeadSignedDomain     = "openinfra-observation-head-v1\x00"
	HeadSignatureContext = "openinfra-observation-head-v1"
	// HeadSuffix is the name suffix of a head object. The batch reader lists .sealed only.
	HeadSuffix = ".head"
	// HeadIntervalBlocks is the pace the Agent writes heads at, in finalized blocks.
	HeadIntervalBlocks = 20
	// HeadMaxAgeBlocks is how old the newest head may be before the reader says so: 40 blocks
	// is about 120 seconds at the 3-second slot.
	HeadMaxAgeBlocks = 40

	headMagic   = "OISH"
	headVersion = 1
	headFixed   = len(headMagic) + 1 + 8 + 1 + 16 + 1 + 8 + 32 + 8 + 32 + 32 + 4
)

// ErrHeadSignature is returned when a head's signature does not verify under the head domain.
var ErrHeadSignature = errors.New("observationbatch: head signature does not verify")

// HeadCover is the last recorded batch of the head's segment.
type HeadCover struct {
	LastSequence uint64
	Link         [32]byte
}

// Head is a signed head. Covered is nil until the segment has a recorded batch. Genesis is the
// chain the head belongs to, and BlockHash the hash of the finalized block at Height (SG15): a
// head of another chain never passes, and a head cannot be signed in advance.
type Head struct {
	LeaseID   uint64
	Stream    Stream
	Segment   [16]byte
	Covered   *HeadCover
	Height    uint64
	Genesis   [32]byte
	BlockHash [32]byte
	Signature []byte
}

// headFields is the fixed layout after the domain: lease, stream, segment, the cover flag and
// the cover (zero when absent), the finalized height, the genesis, then the block hash.
func headFields(h Head) []byte {
	out := make([]byte, 0, 8+1+16+1+8+32+8+32+32)
	out = binary.LittleEndian.AppendUint64(out, h.LeaseID)
	out = append(out, byte(h.Stream))
	out = append(out, h.Segment[:]...)
	if h.Covered != nil {
		out = append(out, 1)
		out = binary.LittleEndian.AppendUint64(out, h.Covered.LastSequence)
		out = append(out, h.Covered.Link[:]...)
	} else {
		out = append(out, 0)
		out = append(out, make([]byte, 8+32)...)
	}
	out = binary.LittleEndian.AppendUint64(out, h.Height)
	out = append(out, h.Genesis[:]...)
	return append(out, h.BlockHash[:]...)
}

func headSignedMessage(h Head) []byte {
	return append([]byte(HeadSignedDomain), headFields(h)...)
}

// VerifyHead checks a head's signature under the head domain with the provider's key.
func VerifyHead(signerPublicKey []byte, h Head) error {
	if err := compositesig.Verify(signerPublicKey, HeadSignatureContext, headSignedMessage(h), h.Signature); err != nil {
		return fmt.Errorf("%w: %v", ErrHeadSignature, err)
	}
	return nil
}

// DecodeHead reads "OISH | version | fields | signature length | signature". It refuses any
// other version, a cover that is not canonical when absent, and trailing bytes.
func DecodeHead(blob []byte) (Head, error) {
	if len(blob) < headFixed {
		return Head{}, fmt.Errorf("%w: shorter than a head", ErrMalformed)
	}
	if string(blob[:len(headMagic)]) != headMagic {
		return Head{}, fmt.Errorf("%w: not a head", ErrMalformed)
	}
	at := len(headMagic)
	if blob[at] != headVersion {
		return Head{}, fmt.Errorf("%w: unsupported head version", ErrMalformed)
	}
	at++
	var h Head
	h.LeaseID = binary.LittleEndian.Uint64(blob[at:])
	at += 8
	if blob[at] > byte(StreamMetrics) {
		return Head{}, fmt.Errorf("%w: unknown stream", ErrMalformed)
	}
	h.Stream = Stream(blob[at])
	at++
	copy(h.Segment[:], blob[at:at+16])
	at += 16
	present := blob[at]
	at++
	last := binary.LittleEndian.Uint64(blob[at:])
	at += 8
	var link [32]byte
	copy(link[:], blob[at:at+32])
	at += 32
	switch present {
	case 1:
		h.Covered = &HeadCover{LastSequence: last, Link: link}
	case 0:
		if last != 0 || link != ([32]byte{}) {
			return Head{}, fmt.Errorf("%w: cover bytes without a cover", ErrMalformed)
		}
	default:
		return Head{}, fmt.Errorf("%w: cover flag", ErrMalformed)
	}
	h.Height = binary.LittleEndian.Uint64(blob[at:])
	at += 8
	copy(h.Genesis[:], blob[at:at+32])
	at += 32
	copy(h.BlockHash[:], blob[at:at+32])
	at += 32
	sigLen := binary.LittleEndian.Uint32(blob[at:])
	at += 4
	if uint64(len(blob)-at) != uint64(sigLen) {
		return Head{}, fmt.Errorf("%w: length does not match the signature", ErrMalformed)
	}
	h.Signature = append([]byte(nil), blob[at:]...)
	return h, nil
}
