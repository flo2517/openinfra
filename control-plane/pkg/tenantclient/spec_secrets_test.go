package tenantclient

import (
	"bytes"
	"errors"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/tenantsecrets"
)

func secretInputs(secrets ...tenantsecrets.Secret) SpecInputs {
	return SpecInputs{
		WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8",
		Image:      "docker.io/library/nginx:latest",
		CPUCores:   1,
		MemoryMB:   128,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
		Secrets:    secrets,
	}
}

// ADR-051 §3: the secrets ride in the spec payload, and nowhere else.
func TestBuildSpecBytesCarriesSecretsInThePayload(t *testing.T) {
	salt := make([]byte, SaltLen)
	specBytes, err := BuildSpecBytes(secretInputs(
		tenantsecrets.Secret{Name: "db-password", Value: []byte("canary-1")},
		tenantsecrets.Secret{Name: "api.key", Value: []byte("canary-2")},
	), salt)
	if err != nil {
		t.Fatal(err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(specBytes[SaltLen:], &request); err != nil {
		t.Fatal(err)
	}
	if len(request.Secrets) != 2 || request.Secrets[0].Name != "db-password" ||
		!bytes.Equal(request.Secrets[1].Value, []byte("canary-2")) {
		t.Fatalf("secrets did not round-trip: %v", request.Secrets)
	}
	// A spec without secrets is byte-identical to what it was before the field
	// existed (wire compatibility): no secrets, no field.
	plain, err := BuildSpecBytes(secretInputs(), salt)
	if err != nil {
		t.Fatal(err)
	}
	var plainRequest agentv1.DeployRequest
	if err := proto.Unmarshal(plain[SaltLen:], &plainRequest); err != nil || len(plainRequest.Secrets) != 0 {
		t.Fatalf("a spec with no secrets must carry none: %v %v", err, plainRequest.Secrets)
	}
}

func TestBuildSpecBytesRefusesSecretsOverTheLimits(t *testing.T) {
	big := make([]byte, tenantsecrets.MaxSecretBytes)
	cases := []struct {
		name    string
		secrets []tenantsecrets.Secret
		want    error
	}{
		{"bad name", []tenantsecrets.Secret{{Name: "../x", Value: []byte("v")}}, tenantsecrets.ErrInvalidName},
		{"duplicate", []tenantsecrets.Secret{{Name: "a", Value: []byte("v")}, {Name: "a", Value: []byte("v")}}, tenantsecrets.ErrDuplicateName},
		{"too large", []tenantsecrets.Secret{{Name: "a", Value: append(big, 0)}}, tenantsecrets.ErrSecretTooLarge},
		{"set too large", []tenantsecrets.Secret{{Name: "a", Value: big}, {Name: "b", Value: big}, {Name: "c", Value: big}, {Name: "d", Value: big}}, tenantsecrets.ErrSetTooLarge},
		// Passes ValidateSet (values + names <= 256 KiB) but the sealed spec,
		// with the envelope's 1136 bytes of overhead, does not fit.
		{"fits the set bound but not the sealed envelope", []tenantsecrets.Secret{
			{Name: "a", Value: big}, {Name: "b", Value: big}, {Name: "c", Value: big}, {Name: "d", Value: make([]byte, 65000)},
		}, ErrSpecTooLarge},
	}
	for _, c := range cases {
		if _, err := BuildSpecBytes(secretInputs(c.secrets...), nil); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	// Three full 64 KiB secrets still fit.
	if _, err := BuildSpecBytes(secretInputs(
		tenantsecrets.Secret{Name: "a", Value: big}, tenantsecrets.Secret{Name: "b", Value: big}, tenantsecrets.Secret{Name: "c", Value: big},
	), nil); err != nil {
		t.Errorf("three 64 KiB secrets must fit: %v", err)
	}
}
