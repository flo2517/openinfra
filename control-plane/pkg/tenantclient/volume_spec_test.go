package tenantclient

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// Only a container mounts volumes: a spec that would not mount them is refused before it is signed.
func TestOnlyAContainerSpecTakesVolumes(t *testing.T) {
	volumes := []*agentv1.VolumeAttachment{{VolumeId: uuid.NewString(), MountPath: "/data"}}
	container := SpecInputs{WorkloadID: uuid.NewString(), Image: "ghcr.io/example/app@sha256:" + vmTestSHA, CPUCores: 1, MemoryMB: 512, Volumes: volumes}
	if _, err := BuildSpecBytes(container, make([]byte, SaltLen)); err != nil {
		t.Fatalf("a container spec with a volume is refused: %v", err)
	}
	database := goodDatabase()
	for name, change := range map[string]func(*SpecInputs){
		"a VM": func(s *SpecInputs) {
			s.Image, s.Runtime = "", agentv1.Runtime_RUNTIME_VM
			s.VM = &VMInputs{ImageURL: "https://images.example.com/app.qcow2", ImageSHA256: vmTestSHA}
		},
		"a function": func(s *SpecInputs) { s.Image, s.Function = "", &FunctionInputs{} },
		"a database": func(s *SpecInputs) { s.Image, s.Database = "", &database },
	} {
		spec := container
		change(&spec)
		_, err := BuildSpecBytes(spec, make([]byte, SaltLen))
		if err == nil || !strings.Contains(err.Error(), "takes no volumes") {
			t.Errorf("%s with a volume: %v", name, err)
		}
	}
}
