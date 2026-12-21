package orchestrator

import (
	"bytes"
	"testing"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/protobuf/proto"
)

// ADR-056 §1: identical replica templates must get distinct resource hashes,
// so they cannot collapse into one lease. The hash covers the stored
// definition bytes, which are the deterministic proto encoding (workloadapi
// validateSubmission), so the replica fields are part of the commitment.
func replicaTestDefinition(groupID string, index uint32) *sharedv1.WorkloadDefinition {
	return &sharedv1.WorkloadDefinition{
		WorkloadId:      "web-service",
		Profile:         sharedv1.WorkloadProfile_WORKLOAD_PROFILE_LATENCY_SENSITIVE,
		Requirements:    &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512, StorageGb: 1},
		DurationSeconds: 3600,
		ReplicaGroupId:  groupID,
		ReplicaIndex:    index,
	}
}

func marshalDefinition(t *testing.T, definition *sharedv1.WorkloadDefinition) []byte {
	t.Helper()
	bytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(definition)
	if err != nil {
		t.Fatalf("marshal definition: %v", err)
	}
	return bytes
}

func TestReplicaIndexChangesResourceHash(t *testing.T) {
	image := "registry.example/web@sha256:abc"
	first := canonicalResourceHash(marshalDefinition(t, replicaTestDefinition("group-1", 0)), image)
	second := canonicalResourceHash(marshalDefinition(t, replicaTestDefinition("group-1", 1)), image)
	if first == second {
		t.Fatalf("replicas 0 and 1 of one group share a resource hash; they would collapse into one lease")
	}
	again := canonicalResourceHash(marshalDefinition(t, replicaTestDefinition("group-1", 0)), image)
	if first != again {
		t.Fatalf("resource hash is not stable for the same replica")
	}
}

func TestNonReplicaDefinitionEncodingIsUnchanged(t *testing.T) {
	// Golden bytes for a non-replica definition, identical to the encoding
	// before replica_group_id (6) and replica_index (7) existed, so existing
	// resource hashes do not change.
	golden := []byte{
		0x0a, 0x0b, 'w', 'e', 'b', '-', 's', 'e', 'r', 'v', 'i', 'c', 'e', // workload_id
		0x10, 0x04, // profile = LATENCY_SENSITIVE
		0x1a, 0x0a, 0x0d, 0x00, 0x00, 0x80, 0x3f, 0x10, 0x80, 0x04, 0x18, 0x01, // requirements
		0x28, 0x90, 0x1c, // duration_seconds = 3600
	}
	if got := marshalDefinition(t, replicaTestDefinition("", 0)); !bytes.Equal(got, golden) {
		t.Fatalf("non-replica encoding changed:\n got  %x\n want %x", got, golden)
	}
}
