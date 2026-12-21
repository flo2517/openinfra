package tenantclient

import (
	"bytes"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/tenantsecrets"
)

// ADR-051 §3: the TSI public key rides the sealed spec payload, so the Agent
// learns it only from a spec the consumer signed.
func TestBuildSpecBytesSealsTheTSIPublicKey(t *testing.T) {
	salt := make([]byte, SaltLen)
	composite, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	key := composite.PublicKey()
	inputs := secretInputs(tenantsecrets.Secret{Name: "db-password", Value: []byte("canary")})
	inputs.TSIPublicKey = key
	specBytes, err := BuildSpecBytes(inputs, salt)
	if err != nil {
		t.Fatalf("BuildSpecBytes: %v", err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(specBytes[SaltLen:], &request); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !bytes.Equal(request.TsiPublicKey, key) {
		t.Fatalf("TSI key not sealed: got %d bytes", len(request.TsiPublicKey))
	}
}

// Without a TSI key the workload cannot rotate: the field stays empty.
func TestBuildSpecBytesWithoutTSIKeyLeavesItEmpty(t *testing.T) {
	salt := make([]byte, SaltLen)
	specBytes, err := BuildSpecBytes(secretInputs(), salt)
	if err != nil {
		t.Fatalf("BuildSpecBytes: %v", err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(specBytes[SaltLen:], &request); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if len(request.TsiPublicKey) != 0 {
		t.Fatalf("expected no TSI key, got %d bytes", len(request.TsiPublicKey))
	}
}

// T3: the sealed key must be a whole composite public key, not any bytes.
func TestBuildSpecBytesRefusesAKeyOfTheWrongShape(t *testing.T) {
	salt := make([]byte, SaltLen)
	inputs := secretInputs()
	inputs.TSIPublicKey = bytes.Repeat([]byte{0x5a}, 32)
	if _, err := BuildSpecBytes(inputs, salt); err == nil {
		t.Fatal("a 32-byte TSI key is not a composite public key and must be refused")
	}
}
