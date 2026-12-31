package main

// tenantctl schedule-group: a replica group (ADR-038 Amendment 1, ADR-056 §1),
// signed by the tenant's own wallet key, like `submit`. Each replica is a
// workload with its own lease, funded and committed by the chain as a single
// lease is. The command prints the plan (commitment, replicas, deposits, free
// balance) before it signs anything, refuses when the balance cannot cover the
// highest fee and the deposits, and reports success only once the group record is finalized and
// every replica's envelope is delivered.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"

	"github.com/openinfra/network/pkg/tenantclient"
)

func runScheduleGroup(args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("tenantctl schedule-group", flag.ContinueOnError)
	flags.SetOutput(errOut)
	genesisOpts := genesisFlags(flags)
	walletPath := flags.String("wallet", "", "the tenant's 32-byte Ed25519 seed file (signs the group call; becomes each lease's consumer)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint (a comma-separated list is tried in order)")
	mailboxesRaw := flags.String("mailboxes", "", "comma-separated mailbox locators (at most two): the delivery argument of every replica and the PUT targets")
	mailboxCA := flags.String("mailbox-ca", "", "with https:// mailboxes: the PEM certificate of each mailbox, one file or one per mailbox in order")
	image := flags.String("image", "", "the workload image of every replica, pinned as name@sha256:<digest>")
	replicas := flags.Uint("replicas", 1, "the replica count, 1 to 8")
	workloadIDsRaw := flags.String("workload-ids", "", "comma-separated UUIDs, one per replica (default: random; pass the same ids to retry the same group)")
	cpuMillicores := flags.Uint("cpu-millicores", 0, "the declared CPU requirement of each replica, in millicores")
	ramMB := flags.Uint64("ram-mb", 0, "the declared RAM requirement of each replica, in MB")
	storageGB := flags.Uint64("storage-gb", 0, "the declared storage requirement of each replica, in GB")
	durationBlocks := flags.Uint("duration-blocks", 0, "the lease term of each replica, in blocks")
	profile := flags.Uint("profile", 1, "the scheduling profile (shared.proto's WorkloadProfile values)")
	zone := flags.String("zone", "", "the required zone (\"\" = none)")
	minReputation := flags.Uint("min-reputation-bps", 0, "the reputation floor in basis points (0 = none)")
	requiresVM := flags.Bool("requires-vm", false, "require a VM-capable provider")
	waitSeconds := flags.Int("wait-secs", 120, "how long to wait for the finalized group record")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint whose answers are not verified against finalized headers (ADR-062 §4 Stage A)")
	if err := flags.Parse(args); err != nil {
		return err
	}

	var missing []string
	for name, value := range map[string]string{"--wallet": *walletPath, "--chain": *chainRPC, "--mailboxes": *mailboxesRaw, "--image": *image} {
		if value == "" {
			missing = append(missing, name)
		}
	}
	if *cpuMillicores == 0 {
		missing = append(missing, "--cpu-millicores")
	}
	if *ramMB == 0 {
		missing = append(missing, "--ram-mb")
	}
	if *storageGB == 0 {
		missing = append(missing, "--storage-gb")
	}
	if *durationBlocks == 0 {
		missing = append(missing, "--duration-blocks")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flags: %s", strings.Join(missing, ", "))
	}
	if !pinnedImage.MatchString(*image) {
		return errors.New("--image must be pinned as name@sha256:<64 lowercase hex>, not a tag")
	}
	n := int(*replicas)
	if *replicas < 1 || *replicas > tenantclient.MaxReplicasPerGroup {
		return fmt.Errorf("--replicas must be between 1 and %d, got %d", tenantclient.MaxReplicasPerGroup, *replicas)
	}
	locators := splitLocators(*mailboxesRaw)
	if len(locators) == 0 || len(locators) > tenantclient.MaxDeliveryLocators {
		return fmt.Errorf("--mailboxes needs between 1 and %d locators, got %d", tenantclient.MaxDeliveryLocators, len(locators))
	}
	// Each https mailbox is trusted only through its own --mailbox-ca; without it the group is refused before anything is paid.
	// Checked before anything is paid, as submit checks them: a locator that is not a URL is refused, and so is an https mailbox
	// with no --mailbox-ca of its own.
	if err := checkDeliveryLocators(locators); err != nil {
		return err
	}
	locatorClients, err := mailboxClients(*mailboxesRaw, *mailboxCA)
	if err != nil {
		return fmt.Errorf("%w (refused before paying)", err)
	}
	cpu, err := checkedUint("--cpu-millicores", uint64(*cpuMillicores), 1<<32-1)
	if err != nil {
		return err
	}
	duration, err := checkedUint("--duration-blocks", uint64(*durationBlocks), 1<<32-1)
	if err != nil {
		return err
	}
	profileV, err := checkedUint("--profile", uint64(*profile), 1<<8-1)
	if err != nil {
		return err
	}
	reputation, err := checkedUint("--min-reputation-bps", uint64(*minReputation), 1<<16-1)
	if err != nil {
		return err
	}
	ramV, err := asInt64("--ram-mb", *ramMB)
	if err != nil {
		return err
	}

	var ids []string
	if *workloadIDsRaw != "" {
		ids = strings.Split(*workloadIDsRaw, ",")
		if len(ids) != n {
			return fmt.Errorf("--workload-ids names %d ids for %d replicas", len(ids), n)
		}
	} else {
		for i := 0; i < n; i++ {
			ids = append(ids, newWorkloadID())
		}
	}
	for _, id := range ids {
		if err := tenantclient.ValidateWorkloadID(id); err != nil {
			return err
		}
	}

	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, errOut); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	genesis, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, errOut)
	if err != nil {
		return err
	}
	// After a key change the client acts for the account, so the balance and the group already placed are the
	// account's (ADR-045 Amendment 12).
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	ownAccount, err := tenantclient.AccountFromSeed(seed)
	if err != nil {
		return err
	}
	resolvedWallet, err := filepath.EvalSymlinks(*walletPath)
	if err != nil {
		return fmt.Errorf("resolve the wallet path: %w", err)
	}
	specs := make([]tenantclient.SpecInputs, n)
	salts := make([][]byte, n)
	for i, id := range ids {
		salt, err := resolveSubmitSalt(nil, seed, genesis, id, *workloadIDsRaw != "", resolvedWallet, client.Account() != ownAccount, errOut)
		if err != nil {
			return err
		}
		salts[i] = salt
		specs[i] = tenantclient.SpecInputs{
			WorkloadID: id,
			Image:      *image,
			CPUCores:   float32(cpu) / 1000.0,
			MemoryMB:   ramV,
			Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
		}
	}
	hashes, err := tenantclient.GroupSpecHashes(specs, salts)
	if err != nil {
		return err
	}
	missingRecords, err := checkGroupRecords(resolvedWallet, ids, salts, hashes)
	if err != nil {
		return err
	}
	commitment := tenantclient.GroupCommitment(hashes)
	submit := tenantclient.GroupSubmitOptions{
		Replicas: specs,
		Salts:    salts,
		Params: tenantclient.ScheduleParams{
			Profile:          uint8(profileV),
			CPUMillicores:    uint32(cpu),
			RAMMB:            *ramMB,
			StorageGB:        *storageGB,
			Zone:             *zone,
			MinReputationBps: uint16(reputation),
			RequiresVM:       *requiresVM,
			DurationBlocks:   uint32(duration),
			DeliveryLocators: locators,
		},
		WaitTimeout:    time.Duration(*waitSeconds) * time.Second,
		PollInterval:   time.Second,
		LocatorClients: locatorClients,
	}
	placed, err := client.GroupPlaced(ctx, submit)
	if err != nil {
		return err
	}
	if !placed {
		// The runtime's call is checked before anything is signed; a placed group resumes without it.
		if err := tenantclient.CheckGroupCall(ctx, client); err != nil {
			return err
		}
	}
	free, err := client.FreeBalance(ctx)
	if err != nil {
		return fmt.Errorf("read the free balance: %w", err)
	}
	perReplica := tenantclient.GroupDepositPerReplica(len(locators))
	total := perReplica * uint64(n)
	needed := tenantclient.RequiredGroupBalance(n, len(locators))

	fmt.Fprintf(out, "replica group: %d replica(s), commitment %x\n", n, commitment)
	for i := range ids {
		fmt.Fprintf(out, "  replica %d: workload %s, spec %x\n", i, ids[i], hashes[i])
	}
	fmt.Fprintf(out, "duration:      %d blocks each, %d MB RAM, %d millicores CPU\n", duration, ramV, cpu)
	fmt.Fprintf(out, "locators:      %s\n", strings.Join(locators, ", "))
	fmt.Fprintf(out, "deposit:       %d per replica, %d in total (held per lease, released when the lease ends)\n", perReplica, total)
	fmt.Fprintf(out, "free balance:  %d\n", free)
	fmt.Fprintf(out, "at signing:    %d free are needed: the highest fee the chain can ask, most of which it gives back in the same block, and the deposit\n", needed)
	if placed {
		fmt.Fprintln(out, "already placed: this request is on chain; resuming delivery (no deposit check, no second signature or fee)")
	} else if err := tenantclient.CheckOrderBalance(free, needed); err != nil {
		return err
	}

	// Every replica is recorded before the group is paid, so a rerun with the same ids is the same group after a key
	// change too.
	for path, record := range missingRecords {
		won, err := publishSubmitRecord(path, record)
		if err != nil {
			return err
		}
		if !won {
			return errors.New("another submit saved a record of these ids at the same moment: nothing was paid by this run; run again with the same flags and --workload-ids " + strings.Join(ids, ","))
		}
	}

	result, err := tenantclient.SubmitGroup(ctx, client, submit)
	if result.Commitment != ([32]byte{}) {
		fmt.Fprintf(out, "commitment:    %x\n", result.Commitment)
	}
	for i, replica := range result.Replicas {
		if replica.Provider == ([32]byte{}) {
			fmt.Fprintf(out, "lease:         replica %d -> %d (not delivered)\n", i, replica.LeaseID)
			continue
		}
		fmt.Fprintf(out, "lease:         replica %d -> %d (provider %x)\n", i, replica.LeaseID, replica.Provider)
		for _, locator := range replica.Locators {
			if locator.Err != nil {
				fmt.Fprintf(out, "delivery:      %s -> FAILED (%v)\n", locator.Locator, locator.Err)
			} else {
				fmt.Fprintf(out, "delivery:      %s -> HTTP %d\n", locator.Locator, locator.StatusCode)
			}
		}
	}
	if err != nil {
		return err
	}
	if !result.DeliveryComplete() {
		return errors.New("the group is placed, but not every replica's envelope reached every locator")
	}
	return nil
}
