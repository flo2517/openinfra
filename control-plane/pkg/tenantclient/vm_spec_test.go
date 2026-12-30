package tenantclient

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"
)

const vmTestSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func vmTestInputs(vm *VMInputs, image string) SpecInputs {
	return SpecInputs{
		WorkloadID: uuid.NewString(),
		Image:      image,
		CPUCores:   1,
		MemoryMB:   512,
		Runtime:    agentv1.Runtime_RUNTIME_VM,
		VM:         vm,
	}
}

// A VM spec's signed bytes say, by themselves, that the workload is a VM: runtime VM, the https
// URL and the hash, and no OCI image. A provider decodes the same bytes on both paths.
func TestAVmSpecSaysItIsAVmAndCarriesItsImage(t *testing.T) {
	inputs := vmTestInputs(&VMInputs{ImageURL: "https://images.example.com/app.qcow2", ImageSHA256: vmTestSHA}, "")
	spec, err := BuildSpecBytes(inputs, make([]byte, SaltLen))
	if err != nil {
		t.Fatalf("a VM spec is refused: %v", err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(spec[SaltLen:], &request); err != nil {
		t.Fatalf("the payload does not decode: %v", err)
	}
	if request.Runtime != agentv1.Runtime_RUNTIME_VM {
		t.Fatalf("runtime = %v, want VM", request.Runtime)
	}
	if request.Vm.GetVmImageUrl() != "https://images.example.com/app.qcow2" || request.Vm.GetVmImageSha256() != vmTestSHA {
		t.Fatalf("the VM block is %v", request.Vm)
	}
	if request.Image != "" {
		t.Fatalf("a VM spec carries an OCI image: %q", request.Image)
	}
}

// A container spec is unchanged: no runtime, no VM block.
func TestAContainerSpecCarriesNoVmBlock(t *testing.T) {
	inputs := SpecInputs{WorkloadID: uuid.NewString(), Image: "ghcr.io/example/app@sha256:" + vmTestSHA, CPUCores: 1, MemoryMB: 512}
	spec, err := BuildSpecBytes(inputs, make([]byte, SaltLen))
	if err != nil {
		t.Fatal(err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(spec[SaltLen:], &request); err != nil {
		t.Fatal(err)
	}
	if (request.Runtime != agentv1.Runtime_RUNTIME_UNSPECIFIED && request.Runtime != agentv1.Runtime_RUNTIME_CONTAINER) || request.Vm != nil {
		t.Fatalf("a container spec carries runtime %v and VM block %v", request.Runtime, request.Vm)
	}
}

func TestAVmSpecIsRefusedWhenItMixesOrMalformsItsImage(t *testing.T) {
	good := &VMInputs{ImageURL: "https://images.example.com/app.qcow2", ImageSHA256: vmTestSHA}
	cases := map[string]SpecInputs{
		"an OCI image too": vmTestInputs(good, "ghcr.io/example/app@sha256:"+vmTestSHA),
		"no VM block, runtime VM": func() SpecInputs {
			in := vmTestInputs(nil, "ghcr.io/example/app@sha256:"+vmTestSHA)
			in.Runtime = agentv1.Runtime_RUNTIME_VM
			return in
		}(),
		"http, not https":    vmTestInputs(&VMInputs{ImageURL: "http://images.example.com/app.qcow2", ImageSHA256: vmTestSHA}, ""),
		"user information":   vmTestInputs(&VMInputs{ImageURL: "https://user:pw@images.example.com/app.qcow2", ImageSHA256: vmTestSHA}, ""),
		"a space in the URL": vmTestInputs(&VMInputs{ImageURL: "https://images.example.com/a b.qcow2", ImageSHA256: vmTestSHA}, ""),
		"upper-case hash":    vmTestInputs(&VMInputs{ImageURL: "https://images.example.com/app.qcow2", ImageSHA256: strings.ToUpper(vmTestSHA)}, ""),
		"short hash":         vmTestInputs(&VMInputs{ImageURL: "https://images.example.com/app.qcow2", ImageSHA256: "abcd"}, ""),
		"a database too": func() SpecInputs {
			in := vmTestInputs(good, "")
			in.Database = &DatabaseInputs{Image: "postgres@sha256:" + vmTestSHA}
			return in
		}(),
	}
	for name, in := range cases {
		if _, err := BuildSpecBytes(in, make([]byte, SaltLen)); err == nil {
			t.Errorf("%s: the spec was signed", name)
		}
	}
}
