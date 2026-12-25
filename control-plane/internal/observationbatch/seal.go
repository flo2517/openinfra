package observationbatch

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	observationv1 "github.com/openinfra/network/protocol/generated/go/observation/v1"
	"google.golang.org/protobuf/proto"
)

// Seal writes one batch the way the Agent's writer does: the plaintext is the ObservationBatch, sealed to the
// recipient under the batch's info, digested, and signed by the writer's key. The reader and its tests use it to
// make batches it can verify; the Agent writes its own (in Rust), which this must match byte for byte.
func Seal(recipient *hybridkem.PublicKey, genesis [32]byte, key *compositesig.PrivateKey, h Header, previous [32]byte, records []Record, gaps []Gap) (Sealed, error) {
	msg := &observationv1.ObservationBatch{
		Version:        ProtoVersion,
		LeaseId:        h.LeaseID,
		Stream:         streamToProto(h.Stream),
		FirstSequence:  h.FirstSequence,
		LastSequence:   h.LastSequence,
		PreviousDigest: previous[:],
	}
	for _, r := range records {
		msg.Records = append(msg.Records, &observationv1.Record{Sequence: r.Sequence, ReceivedAtMs: r.ReceivedAtMs, Payload: r.Payload})
	}
	for _, g := range gaps {
		msg.Gaps = append(msg.Gaps, &observationv1.Gap{
			Stream:         streamToProto(h.Stream),
			FirstSequence:  g.FirstSequence,
			LastSequence:   g.LastSequence,
			DroppedRecords: g.DroppedRecords,
			DroppedBytes:   g.DroppedBytes,
		})
	}
	plain, err := proto.Marshal(msg)
	if err != nil {
		return Sealed{}, fmt.Errorf("encode the batch: %w", err)
	}
	envelope, err := hybridkem.Seal(recipient, info(genesis, h), plain)
	if err != nil {
		return Sealed{}, fmt.Errorf("seal the batch: %w", err)
	}
	digest := digestOf(envelope, h)
	signature, err := key.Sign(SignatureContext, signedMessage(h, digest))
	if err != nil {
		return Sealed{}, fmt.Errorf("sign the batch: %w", err)
	}
	return Sealed{Header: h, Envelope: envelope, Digest: digest, Signature: signature}, nil
}

// EncodeHead writes a signed head in the layout DecodeHead reads: the magic, the version, the fixed fields, and
// the signature with its length. The key signs the head under its own domain.
func EncodeHead(h Head, key *compositesig.PrivateKey) ([]byte, error) {
	if key == nil {
		return nil, errors.New("encode the head: no key")
	}
	signature, err := key.Sign(HeadSignatureContext, headSignedMessage(h))
	if err != nil {
		return nil, fmt.Errorf("sign the head: %w", err)
	}
	h.Signature = signature
	out := make([]byte, 0, headFixed+len(signature))
	out = append(out, headMagic...)
	out = append(out, headVersion)
	out = append(out, headFields(h)...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(signature)))
	return append(out, signature...), nil
}

func streamToProto(s Stream) observationv1.Stream {
	switch s {
	case StreamStderr:
		return observationv1.Stream_STREAM_STDERR
	case StreamMetrics:
		return observationv1.Stream_STREAM_METRICS
	}
	return observationv1.Stream_STREAM_STDOUT
}
