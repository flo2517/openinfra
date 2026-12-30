package observationbatch

import (
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
)

// The Go writer's batch opens with the recipient's key under the signer's key, and its head decodes and verifies.
func TestASealedBatchAndAHeadRoundTrip(t *testing.T) {
	recipient, private, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	genesis := [32]byte{7}
	h := Header{LeaseID: 9, Stream: StreamStdout, FirstSequence: 0, LastSequence: 1}
	sealed, err := Seal(recipient, genesis, signer, h, [32]byte{}, []Record{{Sequence: 0, Payload: []byte("a")}, {Sequence: 1, Payload: []byte("b")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(private, genesis, signer.PublicKey(), sealed)
	if err != nil {
		t.Fatalf("the sealed batch does not open: %v", err)
	}
	if len(opened.Records) != 2 || string(opened.Records[1].Payload) != "b" {
		t.Fatalf("the records are wrong: %+v", opened.Records)
	}

	head := Head{LeaseID: 9, Stream: StreamStdout, Covered: &HeadCover{LastSequence: 1, Link: Link(sealed)}, Height: 40, Genesis: genesis, BlockHash: [32]byte{5}}
	blob, err := EncodeHead(head, signer)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeHead(blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHead(signer.PublicKey(), back); err != nil || back.Height != 40 {
		t.Fatalf("the head does not verify after decoding: %v", err)
	}
}
