package tenantclient

import (
	"bytes"
	"strings"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"
)

// IL48: the image-layers block of the spec, in the same shape the other blocks are tested in.

const layersWorkloadID = "67e55044-10b1-426f-9247-bb680e5fe0c8"

func layersDigest(hexRune byte) string {
	return "sha256:" + strings.Repeat(string(hexRune), 64)
}

func layersInputs(digest string) SpecInputs {
	return SpecInputs{
		WorkloadID:        layersWorkloadID,
		Image:             "registry.example/app@" + digest,
		ImageLayersDigest: digest,
		CPUCores:          1,
		MemoryMB:          128,
		Runtime:           agentv1.Runtime_RUNTIME_CONTAINER,
	}
}

func fixedSalt() []byte {
	salt := make([]byte, SaltLen)
	for i := range salt {
		salt[i] = byte(i)
	}
	return salt
}

func TestImageLayersBlockIsInTheSignedSpec(t *testing.T) {
	digest := layersDigest('a')
	withLayers, err := BuildSpecBytes(layersInputs(digest), fixedSalt())
	if err != nil {
		t.Fatalf("a pinned image-layers spec must build: %v", err)
	}
	plain := layersInputs(digest)
	plain.ImageLayersDigest = ""
	plain.Image = "docker.io/library/busybox:1.36"
	withoutLayers, err := BuildSpecBytes(plain, fixedSalt())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(withLayers, withoutLayers) {
		t.Fatal("the layers digest must change the signed spec bytes (field 17)")
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(withLayers[SaltLen:], &request); err != nil {
		t.Fatal(err)
	}
	if request.GetImageLayers().GetManifestDigest() != digest {
		t.Fatalf("field 17 must carry the manifest digest, got %q", request.GetImageLayers().GetManifestDigest())
	}
}

func TestImageLayersAnotherDigestThanTheImageIsRefused(t *testing.T) {
	inputs := layersInputs(layersDigest('a'))
	inputs.Image = "registry.example/app@" + layersDigest('b')
	_, err := BuildSpecBytes(inputs, fixedSalt())
	if err == nil || !strings.Contains(err.Error(), "pinned to the image layers digest") {
		t.Fatalf("an image pinned to another digest must be refused by name: %v", err)
	}
}

func TestImageLayersMalformedDigestIsRefused(t *testing.T) {
	inputs := layersInputs("sha256:ABC")
	inputs.Image = "registry.example/app@sha256:ABC"
	_, err := BuildSpecBytes(inputs, fixedSalt())
	if err == nil || !strings.Contains(err.Error(), "sha256:<64 lowercase hex>") {
		t.Fatalf("a malformed digest must be refused by name: %v", err)
	}
}

func TestImageLayersWithAFunctionIsRefused(t *testing.T) {
	inputs := layersInputs(layersDigest('a'))
	inputs.Image = ""
	inputs.Function = &FunctionInputs{ImageDigest: "registry.example/fn@" + layersDigest('a'), MemoryMB: 128, MaxDurationMs: 1000}
	_, err := BuildSpecBytes(inputs, fixedSalt())
	if err == nil || !strings.Contains(err.Error(), "a function spec takes no image layers") {
		t.Fatalf("a function with image layers must be refused: %v", err)
	}
}

// IL47: a database block with image layers is refused before anything is signed.
func TestImageLayersWithADatabaseIsRefusedBeforeSigning(t *testing.T) {
	inputs := layersInputs(layersDigest('a'))
	inputs.Database = &DatabaseInputs{}
	specBytes, err := BuildSpecBytes(inputs, fixedSalt())
	if err == nil || !strings.Contains(err.Error(), "a database spec takes no image layers") {
		t.Fatalf("a database with image layers must be refused by name: %v", err)
	}
	if specBytes != nil {
		t.Fatal("a refused spec must not return bytes")
	}
}
