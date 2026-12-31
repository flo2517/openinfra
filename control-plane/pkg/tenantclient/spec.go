package tenantclient

// The spec serialization (ADR-045 §2's WorkloadSpec, this repository's
// pinned wire form until a protocol/ change lands the message -- the PR
// body names the decision and its reasoning):
//
//	spec_bytes = salt(32) ‖ proto3-encoded DeployRequest
//
// - The 32-byte SALT is ADR-045 §2's hiding field: without it, a low-entropy
//   spec (a well-known image with default settings) could be guessed by
//   hashing candidates against the on-chain commitment. It is part of the
//   committed bytes (the hash covers all of spec_bytes) and carries no
//   deploy meaning.
// - The PAYLOAD is the existing `DeployRequest` proto (agent.proto): it
//   already carries everything the Agent acts on -- workload_id, image,
//   limits (cpu/memory/egress), runtime, vm, volumes, security_context --
//   with generated code on BOTH sides (Go: protocol/generated; Rust:
//   agent-api's build-time codegen). Reusing it means the envelope's
//   plaintext needs no new message to be deployable by the Agent's existing
//   executor path, and "the spec reaches the chosen Agent without a Control
//   Plane" (issue #229's AC) holds end to end.
// - The fields the tenant CANNOT know at commit time -- `lease_id` (the
//   chain allocates it inside schedule_workload) and `lease_end` (the
//   lease's term is an on-chain fact) -- are left empty here and OVERWRITTEN
//   by the Agent from the finalized lease (agent-api's specdelivery hook).
//   `workload_definition` (the v1 commitment's input) is likewise left
//   empty: no v2 check consumes it, and its custodial duration_seconds
//   concept does not map to the block-denominated on-chain lease duration
//   (the PR body states the decision; filling it is additive and
//   hash-covered whenever a producer has an honest value).
//
// The commitment is ADR-045 §2's pinned formula (blockchainbridge's
// CanonicalSpecHashV2, #291): sha256("openinfra-spec-v2\0" || spec_bytes)
// over the EXACT bytes produced here -- whoever verifies hashes the bytes
// it received, so no canonical-encoding requirement arises.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/specdomain"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/tenantsecrets"
)

// MaxGPUsPerWorkload mirrors the offer's ceiling (ADR-054 §3.4).
const MaxGPUsPerWorkload = 16

// SaltLen is ADR-045 §2's salt size (32 bytes).
const SaltLen = specdomain.SaltBytes

// SpecInputs is the workload the tenant wants run: the spec's deploy-relevant
// fields (the chain-sourced lease_id/lease_end are NOT inputs -- the Agent
// fills them from the finalized lease).
type SpecInputs struct {
	// WorkloadID names the workload (one lease binds one workload; the
	// Agent's local state keys on it).
	WorkloadID string
	// Image is the OCI reference (container runtime) -- required.
	Image string
	// ImageLayersDigest, when set, makes this an ordinary container whose image comes from the
	// lease's image layers (ADR-077, DeployRequest field 17): the manifest digest, which Image
	// must be pinned to. The Agent fetches the layers and runs the mirror reference they make.
	ImageLayersDigest string
	// CPUCores / MemoryMB / EgressMbps are the limits the Agent will enforce
	// (the on-chain requirements bound them -- check 3; the types mirror
	// agent.proto's ResourceLimits: float / int64 / int32). EgressMbps
	// limits what the workload sends, and separately what it receives, but
	// not where the provider's Agent cannot run tc; 0 means no limit.
	CPUCores   float32
	MemoryMB   int64
	EgressMbps int32
	// GPUCount asks the Agent for whole GPUs (ADR-054 §4); 0 means none and
	// leaves the encoded spec unchanged. The same count must be in the
	// schedule_workload call: the Agent refuses a spec asking for more.
	GPUCount int32
	// Runtime selects the execution backend (v1: container; the VM/volumes/
	// security_context fields ride the same serialization whenever a
	// producer fills them).
	Runtime agentv1.Runtime
	// VM, when set, makes this a VM workload (ADR-033 §4/§9): the spec carries runtime VM and the
	// qcow2 image's https URL and SHA-256, and no OCI image. The same request, signed, is what a
	// provider runs as a VM; a container spec can never carry it, and the reverse.
	VM *VMInputs
	// Volumes are mounted in the workload (ADR-034). The Agent creates a volume
	// for the lease's consumer, and mounts it only for that account's leases.
	// A VM, function or database spec takes none.
	Volumes []*agentv1.VolumeAttachment
	// Secrets are the deploy-time secrets of ADR-051 §3: named values the
	// Agent writes into the workload's secret mount. They ride in the sealed
	// spec only (the same envelope and the same salted commitment as every
	// other field), never in a custodial request and never on chain. The set
	// is checked against ADR-051's limits (tenantsecrets.ValidateSet) and,
	// because the whole sealed spec must fit one mailbox envelope, against the
	// room the envelope's own overhead leaves (ErrSpecTooLarge).
	Secrets []tenantsecrets.Secret
	// TSIPublicKey is the tenant's composite TSI public key (ADR-051 §3, ADR-050
	// §1). It rides the sealed spec, so the Agent learns it only from a spec the
	// consumer signed, and it lets the Agent verify later SecretUpdates. Empty
	// means the workload cannot rotate.
	TSIPublicKey []byte
	// ImageSignatures are the tenant's signatures over Image's digest
	// (ADR-052 §4). They ride in the sealed spec, so the spec_hash commits to
	// them. Optional: an unsigned spec encodes to its pre-change bytes.
	ImageSignatures []*agentv1.ImageSignature
	// ImageSignerPolicy, when set, is the signer policy of ADR-052 amendment 2. The caller checks it
	// before payment (CheckSignerPolicy); the Agent checks it again at deployment.
	ImageSignerPolicy *agentv1.ImageSignerPolicy
	// Function, when set, makes this a serverless function spec (ADR-045 Amendment 5,
	// ADR-061 Stage 1): one function under one reserved lease. The image is then
	// carried by the function block, so Image must be empty, and deploy-time secrets
	// are not accepted (Stage 1 has none).
	Function *FunctionInputs
	// Database, when set, makes this a managed PostgreSQL 18 database (ADR-058, field 19). The database
	// block carries its image, limits and the tenant's pinned key; the three database secrets
	// (server.crt, server.key, scram_verifier) ride the sealed spec like any other secret.
	Database *DatabaseInputs
}

// DatabaseInputs is the managed database block of a spec (ADR-058, ADR-075 Amendment 2).
type DatabaseInputs struct {
	// Image is name@sha256:<64 lowercase hex>. A tag is refused.
	Image string
	// StorageBytes, MemoryBytes, NanoCPUs and PidsLimit are the database's own limits, added to the
	// workload's commitment by the Agent (DP8).
	StorageBytes uint64
	MemoryBytes  int64
	NanoCPUs     int64
	PidsLimit    int64
	// ServerKey is the SHA-256 of the server certificate's SPKI (32 bytes): the pin clients check.
	ServerKey []byte
	// GroupID is the tenant's random 32-byte group id (ADR-075 Amendment 2), kept by the tenant.
	GroupID []byte
}

// VMInputs is a VM workload's image: the qcow2 file's https URL and its SHA-256 (64 lowercase hex).
type VMInputs struct {
	ImageURL    string
	ImageSHA256 string
}

// MaxVMImageURLBytes bounds a VM image URL in the sealed spec.
const MaxVMImageURLBytes = 2048

var vmSHA256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ValidateVM checks a VM image: an https URL without user information, and a 64-hex SHA-256.
func ValidateVM(vm VMInputs) error {
	if len(vm.ImageURL) == 0 || len(vm.ImageURL) > MaxVMImageURLBytes || strings.ContainsAny(vm.ImageURL, " \t\r\n") {
		return fmt.Errorf("tenantclient: the VM image URL must be 1..=%d bytes with no spaces", MaxVMImageURLBytes)
	}
	u, err := url.Parse(vm.ImageURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("tenantclient: the VM image must be an https URL with no user information")
	}
	if !vmSHA256.MatchString(vm.ImageSHA256) {
		return errors.New("tenantclient: the VM image SHA-256 must be 64 lowercase hex digits")
	}
	return nil
}

// DatabaseSecretNames are the only secrets a database spec carries (DP16 revision 3).
var DatabaseSecretNames = []string{"server.crt", "server.key", "scram_verifier"}

// ValidateDatabase checks a database block before anything is signed or sent.
func ValidateDatabase(d DatabaseInputs) error {
	if !digestRef.MatchString(d.Image) {
		return fmt.Errorf("tenantclient: the database image must be name@sha256:<64 lowercase hex>; a tag is refused")
	}
	if len(d.ServerKey) != 32 {
		return fmt.Errorf("tenantclient: the database server key pin must be 32 bytes, got %d", len(d.ServerKey))
	}
	if len(d.GroupID) != 32 {
		return fmt.Errorf("tenantclient: the database group id must be 32 bytes, got %d", len(d.GroupID))
	}
	if allZero(d.GroupID) {
		return fmt.Errorf("tenantclient: the database group id must not be all zero")
	}
	if d.StorageBytes == 0 || d.MemoryBytes <= 0 || d.NanoCPUs <= 0 || d.PidsLimit <= 0 {
		return fmt.Errorf("tenantclient: the database limits must be positive")
	}
	// The bounds every Agent holds an order to, so that none is paid for and then refused.
	if d.StorageBytes < 1<<30 || d.NanoCPUs < 10_000_000 || d.PidsLimit > 512 {
		return fmt.Errorf("tenantclient: a database takes at least 1 GiB of storage and 0.01 core, and 512 processes at most")
	}
	return nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// FunctionInputs is the function block of a serverless spec (ADR-045 Amendment 5).
type FunctionInputs struct {
	// ImageDigest is the image as name@sha256:<64 lowercase hex>. A tag is refused (ADR-061 §3).
	ImageDigest string
	// MemoryMB is 1..=MaxFunctionMemoryMB (ADR-061 Q3).
	MemoryMB uint32
	// MaxDurationMs is 0 (the Agent's default) or at most MaxFunctionDurationMs.
	MaxDurationMs uint64
}

// FunctionSlots is how many invocations of one function may run at once. The Agent's lease must
// cover all of them, so a function commits FunctionSlots times its memory of RAM (FC2). It mirrors
// the Agent's PER_FUNCTION_CONCURRENCY (agent-core invocation.rs).
const FunctionSlots = 4

// MaxFunctionMemoryMB and MaxFunctionDurationMs are the Stage 1 limits (ADR-061 Q3, §5).
const (
	MaxFunctionMemoryMB   = 512
	MaxFunctionDurationMs = 300_000
)

// ErrInvalidFunction is returned for a function block the Agent would refuse.
var ErrInvalidFunction = errors.New("tenantclient: invalid function block")

var bareDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var digestRef = regexp.MustCompile(`^[a-z0-9]+([._/:-][a-z0-9]+)*@sha256:[0-9a-f]{64}$`)

// ValidateFunction checks a function block before anything is signed or sent, with the
// limits the Agent enforces (the Agent checks them again).
func ValidateFunction(f FunctionInputs) error {
	if !digestRef.MatchString(f.ImageDigest) {
		return fmt.Errorf("%w: the image must be name@sha256:<64 lowercase hex>; a tag is refused", ErrInvalidFunction)
	}
	if f.MemoryMB < 1 || f.MemoryMB > MaxFunctionMemoryMB {
		return fmt.Errorf("%w: memory must be 1..=%d MiB, got %d", ErrInvalidFunction, MaxFunctionMemoryMB, f.MemoryMB)
	}
	if f.MaxDurationMs > MaxFunctionDurationMs {
		return fmt.Errorf("%w: max duration must be 0 (the default) or at most %d ms, got %d", ErrInvalidFunction, MaxFunctionDurationMs, f.MaxDurationMs)
	}
	return nil
}

// ErrSignerPolicyKind refuses a signer policy on a workload whose image signatures nobody checks (ADR-052
// amendment 2).
var ErrSignerPolicyKind = errors.New("tenantclient: image signatures are not checked for this kind of workload: a VM or a managed database takes no signer policy")

// ErrSpecTooLarge is returned when a spec carrying secrets would not fit one
// sealed mailbox envelope (tenantsecrets.MaxEnvelopeBytes, 256 KiB).
var ErrSpecTooLarge = errors.New("tenantclient: the spec does not fit one sealed mailbox envelope")

// ValidateWorkloadID checks a workload id against the system-wide UUID
// contract (#319): google/uuid's Parse -- the very call internal/workloadapi's
// submit path makes ("workload_id must be a UUID", service.go) and the form
// the Agent executor's deploy gate accepts (agent-executor's Uuid::parse_str,
// lib.rs's deployment gate and vm/mod.rs's validate). The accepted forms are
// Parse's: hyphenated 8-4-4-4-12, simple (32 hex chars), urn:uuid: and
// braced -- case-insensitive, and NEITHER gate enforces a version (v1, v4,
// the nil UUID all parse). A non-UUID id must be refused here, before
// signing schedule_workload: the chain hashes the spec and schedules
// regardless, so a non-UUID id would otherwise reach the Agent only to be
// refused at its deploy gate -- after scheduling + delivery (#319, found in
// #314's #281 fresh-stack runs).
func ValidateWorkloadID(id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return fmt.Errorf("%w (the contract internal/workloadapi enforces and the Agent executor's deploy gate checks), got %q",
			ErrWorkloadIDNotUUID, id)
	}
	return nil
}

// BuildSpecBytes returns the tenant's spec_bytes: the 32-byte salt ‖ the
// proto3 encoding of the DeployRequest payload. The salt is generated from
// crypto/rand unless `salt` is supplied (tests + the deterministic-retry
// case: the SAME bytes are the SAME request -- ADR-038 §2's idempotency).
func BuildSpecBytes(inputs SpecInputs, salt []byte) ([]byte, error) {
	if inputs.WorkloadID == "" {
		return nil, fmt.Errorf("tenantclient: the spec needs a workload_id (one lease binds one named workload)")
	}
	if err := ValidateWorkloadID(inputs.WorkloadID); err != nil {
		return nil, err
	}
	// IL47: a database block and image layers are never signed together: every Agent refuses that
	// combination (IL31), so the client refuses it before anything is signed.
	if inputs.Database != nil && inputs.ImageLayersDigest != "" {
		return nil, fmt.Errorf("tenantclient: a database spec takes no image layers")
	}
	// Volumes are mounted in a container only: with any of these blocks they would be signed and
	// then not mounted, so the data the tenant meant to keep would be lost.
	if len(inputs.Volumes) > 0 && (inputs.VM != nil || inputs.Function != nil || inputs.Database != nil) {
		return nil, fmt.Errorf("tenantclient: a VM, a function or a database spec takes no volumes")
	}
	// Image signatures are checked for a container and for a function only: with a policy, every provider
	// refuses a VM and a managed database, so the client refuses them before anything is signed or paid.
	if inputs.ImageSignerPolicy != nil && (inputs.VM != nil || inputs.Database != nil) {
		return nil, ErrSignerPolicyKind
	}
	if inputs.VM != nil {
		// A VM spec is a VM and nothing else: no OCI image, no block, no layers, no secrets.
		if inputs.Image != "" || inputs.Database != nil || inputs.Function != nil || inputs.ImageLayersDigest != "" {
			return nil, fmt.Errorf("tenantclient: a VM spec takes its qcow2 image in the VM block and no other image or block")
		}
		if len(inputs.Secrets) > 0 {
			return nil, fmt.Errorf("tenantclient: a VM spec takes no deploy-time secrets")
		}
		if inputs.Runtime != agentv1.Runtime_RUNTIME_UNSPECIFIED && inputs.Runtime != agentv1.Runtime_RUNTIME_VM {
			return nil, fmt.Errorf("tenantclient: a VM spec's runtime is VM, not %v", inputs.Runtime)
		}
		if err := ValidateVM(*inputs.VM); err != nil {
			return nil, err
		}
	} else if inputs.Runtime == agentv1.Runtime_RUNTIME_VM {
		return nil, fmt.Errorf("tenantclient: a VM runtime needs the VM block (the qcow2 URL and its SHA-256)")
	}
	if inputs.Function != nil {
		if inputs.Image != "" {
			return nil, fmt.Errorf("tenantclient: a function spec carries its image in the function block, not in Image")
		}
		if len(inputs.Secrets) > 0 {
			return nil, fmt.Errorf("tenantclient: a function spec takes no deploy-time secrets in Stage 1")
		}
		if err := ValidateFunction(*inputs.Function); err != nil {
			return nil, err
		}
	} else if inputs.VM == nil && inputs.Image == "" && inputs.Database == nil {
		return nil, fmt.Errorf("tenantclient: the spec needs an image")
	}
	if inputs.Database != nil {
		if inputs.Function != nil {
			return nil, fmt.Errorf("tenantclient: a database spec cannot also be a function")
		}
		if err := ValidateDatabase(*inputs.Database); err != nil {
			return nil, err
		}
		if inputs.Image != "" && inputs.Image != inputs.Database.Image {
			return nil, fmt.Errorf("tenantclient: a database spec's image is its database image")
		}
		if !sameNames(inputs.Secrets, DatabaseSecretNames) {
			return nil, fmt.Errorf("tenantclient: a database spec carries exactly the secrets %v", DatabaseSecretNames)
		}
	}
	if inputs.ImageLayersDigest != "" {
		if inputs.Function != nil {
			return nil, fmt.Errorf("tenantclient: a function spec takes no image layers")
		}
		if !bareDigest.MatchString(inputs.ImageLayersDigest) {
			return nil, fmt.Errorf("tenantclient: the image layers digest must be sha256:<64 lowercase hex>")
		}
		if !strings.HasSuffix(inputs.Image, "@"+inputs.ImageLayersDigest) {
			return nil, fmt.Errorf("tenantclient: the image must be pinned to the image layers digest %s", inputs.ImageLayersDigest)
		}
	}
	if inputs.GPUCount < 0 || inputs.GPUCount > MaxGPUsPerWorkload {
		return nil, fmt.Errorf("tenantclient: the GPU count must be between 0 and %d, got %d", MaxGPUsPerWorkload, inputs.GPUCount)
	}
	if len(salt) == 0 {
		salt = make([]byte, SaltLen)
		if _, err := rand.Read(salt); err != nil {
			return nil, fmt.Errorf("tenantclient: generate the spec salt: %w", err)
		}
	}
	if len(salt) != SaltLen {
		return nil, fmt.Errorf("tenantclient: the spec salt must be exactly %d bytes, got %d", SaltLen, len(salt))
	}
	request := &agentv1.DeployRequest{
		WorkloadId: inputs.WorkloadID,
		Image:      inputs.Image,
		Limits: &agentv1.ResourceLimits{
			CpuCores:   inputs.CPUCores,
			MemoryMb:   inputs.MemoryMB,
			EgressMbps: inputs.EgressMbps,
			GpuCount:   inputs.GPUCount,
		},
		Runtime:           inputs.Runtime,
		ImageSignatures:   inputs.ImageSignatures,
		ImageSignerPolicy: inputs.ImageSignerPolicy,
		Volumes:           inputs.Volumes,
		// lease_id / lease_end / scheduling_block_hash: deliberately empty
		// -- the Agent overwrites them from the finalized chain (the module
		// doc's chain-fills-the-lease-sourced-fields rule).
	}
	if inputs.VM != nil {
		request.Runtime = agentv1.Runtime_RUNTIME_VM
		request.Image = ""
		request.Vm = &agentv1.VmSpec{VmImageUrl: inputs.VM.ImageURL, VmImageSha256: inputs.VM.ImageSHA256}
	}
	if inputs.Database != nil {
		request.Image = inputs.Database.Image
		request.Database = DatabaseBlock(*inputs.Database)
	}
	if inputs.ImageLayersDigest != "" {
		request.ImageLayers = &agentv1.ImageLayers{ManifestDigest: inputs.ImageLayersDigest}
	}
	if inputs.Function != nil {
		request.Function = &agentv1.FunctionSpec{
			ImageDigest:   inputs.Function.ImageDigest,
			MemoryMb:      inputs.Function.MemoryMB,
			MaxDurationMs: inputs.Function.MaxDurationMs,
		}
	}
	if len(inputs.Secrets) > 0 {
		if err := tenantsecrets.ValidateSet(inputs.Secrets); err != nil {
			return nil, err
		}
		for _, secret := range inputs.Secrets {
			request.Secrets = append(request.Secrets, &agentv1.SecretFile{
				Name:  secret.Name,
				Value: secret.Value,
			})
		}
	}
	if len(inputs.TSIPublicKey) > 0 {
		if want := compositesig.Composite65.PublicKeySize(); len(inputs.TSIPublicKey) != want {
			return nil, fmt.Errorf("tenantclient: the TSI public key must be a %d-byte composite key, got %d bytes", want, len(inputs.TSIPublicKey))
		}
		request.TsiPublicKey = append([]byte(nil), inputs.TSIPublicKey...)
	}
	payload, err := proto.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("tenantclient: encode the spec payload: %w", err)
	}
	// The sealed envelope is the encapsulation (1120) plus the AEAD tag
	// (16) plus the plaintext -- the spec bytes. Every spec is sealed, with or
	// without secrets, so the bound applies to every spec: a spec the mailbox
	// would refuse is refused before it is signed and paid for.
	sealed := hybridkem.EncapsulationSize + hybridkem.TagSize + SaltLen + len(payload)
	if sealed > tenantsecrets.MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: %d bytes sealed, the bound is %d", ErrSpecTooLarge, sealed, tenantsecrets.MaxEnvelopeBytes)
	}
	specBytes := make([]byte, 0, SaltLen+len(payload))
	specBytes = append(specBytes, salt...)
	specBytes = append(specBytes, payload...)
	return specBytes, nil
}

// SpecHash returns ADR-045 §2's commitment over the exact spec_bytes:
// sha256("openinfra-spec-v2\0" || spec_bytes) -- the formula #291 merged
// (blockchainbridge.CanonicalSpecHashV2) and the cross-language vectors pin.
// This is the value schedule_workload's workload_id_hash carries and the
// lease's resource_hash becomes.
func SpecHash(specBytes []byte) ([32]byte, error) {
	return specdomain.Commitment(specBytes)
}

// sameNames reports whether the secrets carry exactly the names given, each once.
func sameNames(secrets []tenantsecrets.Secret, names []string) bool {
	if len(secrets) != len(names) {
		return false
	}
	seen := map[string]bool{}
	for _, secret := range secrets {
		seen[secret.Name] = true
	}
	for _, name := range names {
		if !seen[name] {
			return false
		}
	}
	return len(seen) == len(names)
}

// DatabaseBlock is the spec's database block for these inputs. The engine and version are the constants the
// group hash uses, so the order and its record name the same engine (the Agent accepts only these).
func DatabaseBlock(d DatabaseInputs) *agentv1.DatabaseBlock {
	return &agentv1.DatabaseBlock{
		Engine:       DatabaseEngine,
		Version:      DatabaseEngineVersion,
		Image:        d.Image,
		Members:      1,
		StorageBytes: d.StorageBytes,
		MemoryBytes:  d.MemoryBytes,
		NanoCpus:     d.NanoCPUs,
		PidsLimit:    d.PidsLimit,
		Username:     "tenant",
		Database:     "app",
		ServerKey:    append([]byte(nil), d.ServerKey...),
		GroupId:      append([]byte(nil), d.GroupID...),
	}
}
