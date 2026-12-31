package provider

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/openinfra/network/pkg/tenantclient"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// The apply path (ADR-062 §7). Create signs and submits with the tenant's
// own wallet and waits for the finalized decision. Read and Delete talk to
// the chain only. None of them calls a Control Plane.

const (
	defaultProfile = 1
	submitWait     = 120 * time.Second
	pollEvery      = time.Second
	chainTimeout   = 15 * time.Second
)

// unknownNetwork is the warning for a workload whose network nothing names.
const unknownNetwork = "neither the configuration nor a pin beside the wallet names this workload's network, so the node's answer was not checked against one; set the genesis attribute or " + GenesisEnv

// workloadModel mirrors the schema. Only public values and the wallet path
// are stored; the seed and the passphrase never are.
type workloadModel struct {
	ID             types.String `tfsdk:"id"`
	WalletPath     types.String `tfsdk:"wallet_path"`
	Chain          types.String `tfsdk:"chain"`
	Mailboxes      types.List   `tfsdk:"mailboxes"`
	Image          types.String `tfsdk:"image"`
	CPUMillicores  types.Int64  `tfsdk:"cpu_millicores"`
	RAMMB          types.Int64  `tfsdk:"ram_mb"`
	StorageGB      types.Int64  `tfsdk:"storage_gb"`
	DurationBlocks types.Int64  `tfsdk:"duration_blocks"`
	Zone           types.String `tfsdk:"zone"`
	LeaseID        types.Int64  `tfsdk:"lease_id"`
	SpecHash       types.String `tfsdk:"spec_hash"`
	Genesis        types.String `tfsdk:"genesis"`
	AcceptGenesis  types.Bool   `tfsdk:"accept_genesis"`
}

func (r *WorkloadResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m workloadModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var mailboxes []string
	resp.Diagnostics.Append(m.Mailboxes.ElementsAs(ctx, &mailboxes, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	endpoints, err := tenantclient.ParseEndpoints(m.Chain.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
		return
	}
	for _, endpoint := range endpoints {
		if err := requireLoopbackChain(endpoint); err != nil {
			resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
			return
		}
	}
	seed, warning, err := loadSeed(m.WalletPath.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload wallet", err.Error())
		return
	}
	defer zeroSeed(seed)
	if warning != "" {
		resp.Diagnostics.AddWarning("openinfra_workload wallet", warning)
	}

	workloadID, err := newWorkloadID()
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload id", err.Error())
		return
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: chainTimeout})
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain client", err.Error())
		return
	}
	node, err := client.GenesisHash(ctx)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
		return
	}
	// The genesis the spec salt and the signature bind to, checked against the
	// configuration and the wallet's pin before anything is submitted (EF4).
	genesis, notice, err := resolveGenesis(node, m.WalletPath.ValueString(), m.Genesis.ValueString(), m.AcceptGenesis.ValueBool())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload genesis", err.Error())
		return
	}
	if notice != "" {
		resp.Diagnostics.AddWarning("openinfra_workload genesis", notice)
	}
	// Submit signs for the same genesis: the client refuses any other one (tenantclient pin).
	client.PinGenesis(genesis)
	salt, err := currentSalt.Salt(seed, genesis, workloadID)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload salt", err.Error())
		return
	}
	// BuildSpecBytes replaces an empty salt with a random one, which the tenant
	// could not reproduce. Refuse anything but the derived 32 bytes before Submit.
	if len(salt) != 32 {
		resp.Diagnostics.AddError("openinfra_workload salt", "the spec salt must be 32 bytes")
		return
	}
	// Each attribute is checked against the width its wire field carries before
	// anything is signed, so an out-of-range value is refused rather than wrapped.
	cpuMillicores, err := boundedAttr("cpu_millicores", m.CPUMillicores.ValueInt64(), 1<<32-1)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload cpu_millicores", err.Error())
		return
	}
	ramMB, err := boundedAttr("ram_mb", m.RAMMB.ValueInt64(), 1<<63-1)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload ram_mb", err.Error())
		return
	}
	storageGB, err := boundedAttr("storage_gb", m.StorageGB.ValueInt64(), 1<<63-1)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload storage_gb", err.Error())
		return
	}
	durationBlocks, err := boundedAttr("duration_blocks", m.DurationBlocks.ValueInt64(), 1<<32-1)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload duration_blocks", err.Error())
		return
	}
	result, err := tenantclient.Submit(ctx, client, tenantclient.SubmitOptions{
		Spec: tenantclient.SpecInputs{
			WorkloadID: workloadID,
			Image:      m.Image.ValueString(),
			CPUCores:   float32(cpuMillicores) / 1000.0,
			MemoryMB:   ramMB,
			Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
		},
		Salt: salt,
		Params: tenantclient.ScheduleParams{
			Profile:          defaultProfile,
			CPUMillicores:    uint32(cpuMillicores),
			RAMMB:            uint64(ramMB),
			StorageGB:        uint64(storageGB),
			Zone:             m.Zone.ValueString(),
			DurationBlocks:   uint32(durationBlocks),
			DeliveryLocators: mailboxes,
		},
		WaitTimeout:  submitWait,
		PollInterval: pollEvery,
	})

	m.ID = types.StringValue(workloadID)
	if result.LeaseID != 0 {
		// A scheduled lease is recorded even when delivery failed, so the
		// tenant can retry or stop it instead of losing track of it.
		m.LeaseID = types.Int64Value(int64(result.LeaseID))
		m.SpecHash = types.StringValue(fmt.Sprintf("%x", result.SpecHash))
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload submit", err.Error())
		return
	}
	if result.LeaseID == 0 {
		resp.Diagnostics.AddError("openinfra_workload submit", "the chain did not return a lease")
		return
	}
	// Submit returns no error when a mailbox refuses the envelope; the
	// outcome is per locator. One mailbox that took it is enough: the Agent
	// reads every mailbox the order names. An error here would mark a lease
	// that works for replacement, so it is one only when none took it.
	var missing []string
	for _, locator := range result.Locators {
		if !locator.OK() {
			missing = append(missing, locator.Locator)
		}
	}
	if len(missing) > 0 && len(missing) == len(result.Locators) {
		resp.Diagnostics.AddError("openinfra_workload delivery", fmt.Sprintf(
			"lease %d is on chain and recorded in state, but no mailbox took the spec envelope (%s), so no Agent will deploy it. Run terraform destroy to stop the lease. The next terraform apply replaces it: it stops this lease and places a second order.",
			result.LeaseID, strings.Join(missing, ", ")))
		return
	}
	if len(missing) > 0 {
		resp.Diagnostics.AddWarning("openinfra_workload delivery", fmt.Sprintf(
			"lease %d: these mailboxes did not take the spec envelope: %s. Another one did, and the Agent can deploy from it.",
			result.LeaseID, strings.Join(missing, ", ")))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *WorkloadResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m workloadModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.LeaseID.IsNull() {
		return
	}
	endpoints, err := tenantclient.ParseEndpoints(m.Chain.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
		return
	}
	for _, endpoint := range endpoints {
		if err := requireLoopbackChain(endpoint); err != nil {
			resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
			return
		}
	}
	// Reads need no key: the finalized Leases entry is public. The zero seed
	// only satisfies the client constructor and never signs.
	client, err := tenantclient.NewFailoverClient(endpoints, make([]byte, 32), &http.Client{Timeout: chainTimeout})
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain client", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(ctx, chainTimeout)
	defer cancel()
	// On another network the lease is not there, or is somebody else's: the
	// workload would leave the state while it still runs.
	node, err := client.GenesisHash(ctx)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
		return
	}
	known, err := checkGenesis(node, m.WalletPath.ValueString(), m.Genesis.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload genesis", err.Error())
		return
	}
	if !known {
		resp.Diagnostics.AddWarning("openinfra_workload genesis", unknownNetwork)
	}
	lease, found, err := client.Lease(ctx, uint64(m.LeaseID.ValueInt64()))
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload read", err.Error())
		return
	}
	// A lease that is gone or has ended (drift) is removed from state, so the
	// next plan creates a new workload. Created and Active keep the resource,
	// unless the lease was cancelled or abandoned before it started.
	if !found || leaseEnded(lease.State) {
		resp.State.RemoveResource(ctx)
		return
	}
	cancelled, err := client.CancelledUnstarted(ctx, uint64(m.LeaseID.ValueInt64()))
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload read", err.Error())
		return
	}
	if cancelled {
		resp.State.RemoveResource(ctx)
	}
}

// Lease states of pallet_lease (the byte at offset 104 of Leases[id]).
const (
	leaseStateCreated   byte = 0
	leaseStateActive    byte = 1
	leaseStateCompleted byte = 2
	leaseStateExpired   byte = 3
	leaseStateDisputed  byte = 4
)

// leaseEnded reports a lease that no longer runs. Created and Active are
// still running or about to: a fresh Create must not look ended.
func leaseEnded(state byte) bool {
	switch state {
	case leaseStateCompleted, leaseStateExpired, leaseStateDisputed:
		return true
	}
	return false
}

// ImportState is not supported: the spec (image, mailboxes, wallet path) is
// not on chain, so an import could not fill the arguments and the next plan
// would replace the workload. Destroy and create again instead.
func (r *WorkloadResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("openinfra_workload import", "import is not supported: the spec is not on chain, so the arguments cannot be recovered; destroy the workload and create it again")
}

func (r *WorkloadResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("openinfra_workload update", "every argument forces replacement; an in-place update is not supported")
}

func (r *WorkloadResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m workloadModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.LeaseID.IsNull() {
		return
	}
	endpoints, err := tenantclient.ParseEndpoints(m.Chain.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
		return
	}
	for _, endpoint := range endpoints {
		if err := requireLoopbackChain(endpoint); err != nil {
			resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
			return
		}
	}
	seed, warning, err := loadSeed(m.WalletPath.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload wallet", err.Error())
		return
	}
	defer zeroSeed(seed)
	if warning != "" {
		resp.Diagnostics.AddWarning("openinfra_workload wallet", warning)
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: chainTimeout})
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain client", err.Error())
		return
	}
	// On another network "the lease has ended" would drop a workload that still
	// runs, and a stop would be signed for somebody else's lease.
	genesisCtx, cancelGenesis := context.WithTimeout(ctx, chainTimeout)
	node, err := client.GenesisHash(genesisCtx)
	cancelGenesis()
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload chain", err.Error())
		return
	}
	known, err := checkGenesis(node, m.WalletPath.ValueString(), m.Genesis.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload genesis", err.Error())
		return
	}
	if !known {
		resp.Diagnostics.AddWarning("openinfra_workload genesis", unknownNetwork)
	}
	client.PinGenesis(node)
	// A lease that already ended needs no completion. Asking again would fail
	// and leave the resource stuck in state, so destroy checks it first.
	readCtx, cancel := context.WithTimeout(ctx, chainTimeout)
	lease, found, err := client.Lease(readCtx, uint64(m.LeaseID.ValueInt64()))
	cancel()
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload read", err.Error())
		return
	}
	if !found || leaseEnded(lease.State) {
		resp.Diagnostics.AddWarning("openinfra_workload stop", "the lease has already ended on chain; nothing to stop")
		return
	}
	cancelledCtx, cancelCancelled := context.WithTimeout(ctx, chainTimeout)
	cancelled, err := client.CancelledUnstarted(cancelledCtx, uint64(m.LeaseID.ValueInt64()))
	cancelCancelled()
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload read", err.Error())
		return
	}
	if cancelled {
		resp.Diagnostics.AddWarning("openinfra_workload stop", "the lease was cancelled before it started; nothing to stop")
		return
	}
	outcome, err := client.Stop(ctx, uint64(m.LeaseID.ValueInt64()), submitWait)
	if err != nil {
		resp.Diagnostics.AddError("openinfra_workload stop", err.Error())
		return
	}
	if outcome == tenantclient.StopCancelled {
		resp.Diagnostics.AddWarning("openinfra_workload stop", "the lease had not started and was cancelled; within the cancel window the base scheduling deposit is burned")
	}
}

// newWorkloadID mints a uuid-v4-shaped workload id, the shape the Agent's
// deploy gate accepts.
func newWorkloadID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate the workload id: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

func zeroSeed(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
