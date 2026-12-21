package tenantclient

import (
	"bytes"
	"encoding/hex"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"time"
)

// ADR-052 §4 carrier (issue #345): `image_signatures` (field 13) is additive.
// An unsigned DeployRequest must encode to the bytes it encoded to before the
// field existed, so every spec_hash committed before this change still
// verifies. The golden below was captured from the pre-change generated code.
const unsignedDeployRequestGoldenHex = "0a2436376535353034342d313062312d343236662d393234372d6262363830653566653063381201371a61646f636b65722e696f2f6c6962726172792f62757379626f78407368613235363a313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131312a060880e2cfaa06"

func unsignedDeployRequestForCompat() *agentv1.DeployRequest {
	return &agentv1.DeployRequest{
		WorkloadId: "67e55044-10b1-426f-9247-bb680e5fe0c8",
		LeaseId:    "7",
		Image:      "docker.io/library/busybox@sha256:" + "1111111111111111111111111111111111111111111111111111111111111111",
		LeaseEnd:   timestamppb.New(time.Unix(1700000000, 0).UTC()),
	}
}

func TestUnsignedSpecEncodesToPreChangeBytes(t *testing.T) {
	got, err := proto.MarshalOptions{Deterministic: true}.Marshal(unsignedDeployRequestForCompat())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != unsignedDeployRequestGoldenHex {
		t.Fatalf("an unsigned spec must keep its pre-change bytes (and so its spec_hash):\n got %x\nwant %s", got, unsignedDeployRequestGoldenHex)
	}
}

func TestSignedSpecCarriesSignaturesAndChangesItsCommitment(t *testing.T) {
	unsigned := unsignedDeployRequestForCompat()
	signed := unsignedDeployRequestForCompat()
	signed.ImageSignatures = []*agentv1.ImageSignature{{
		PublisherPublicKey: bytes.Repeat([]byte{0x01}, 4),
		Signature:          bytes.Repeat([]byte{0x02}, 4),
	}}
	a, err := proto.MarshalOptions{Deterministic: true}.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("a signed spec must commit to its signatures: the bytes must differ")
	}
	var decoded agentv1.DeployRequest
	if err := proto.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.ImageSignatures) != 1 || !bytes.Equal(decoded.ImageSignatures[0].Signature, bytes.Repeat([]byte{0x02}, 4)) {
		t.Fatalf("signatures did not round-trip: %+v", decoded.ImageSignatures)
	}
}
