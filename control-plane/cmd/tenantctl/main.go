// Command tenantctl is the TENANT-side client of ADR-045 §3-§4 (issue
// #229 slice 2): it submits a workload-spec request the tenant signs
// THEMSELVES -- no Control Plane anywhere in the path ("a Portal never
// signs for the tenant", ADR-045 §1). The flow (ADR-045 §3's steps 1-4):
//
//  1. build the spec (salt ‖ DeployRequest payload), compute the v2
//     commitment, sign+submit schedule_workload(spec_hash, …, delivery)
//     with the tenant's Ed25519 wallet key;
//  2. wait for the finalized decision (the lease id);
//  3. read the chosen provider's published encryption key;
//  4. seal the spec envelope (HPKE, the lease- and chain-bound info), sign
//     it for PutEnvelope with the same key (ADR-045 Amendment 1: the
//     mailbox accepts only a signature by the lease's `consumer`), and PUT
//     it to every delivery locator (the mailbox, ADR-045 §4).
//
// The Agent then polls the locators, opens the envelope, verifies the
// commitment, and deploys (provider-agent's ADR-045 §4 delivery path).
//
//	tenantctl submit --wallet tenant.key --chain http://127.0.0.1:9944 \
//	    --mailboxes http://127.0.0.1:8081[,http://backup.example:8081] \
//	    --image docker.io/library/busybox@sha256:<64 hex> \
//	    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
//	    --duration-blocks 5000 [--profile 1] [--zone eu] [--workload-id ID] \
//	    [--salt-hex HEX] [--wait-secs 120]
//
//	tenantctl put-envelope --wallet tenant.key --chain http://127.0.0.1:9944 \
//	    --mailbox http://127.0.0.1:8081 --lease-id 42 --envelope sealed.bin
//
// `put-envelope` signs + PUTs an ALREADY-SEALED envelope (the E2E suite's
// mismatch row uses it: an envelope whose spec is not the committed one --
// the consumer's signature authorizes delivery of the bytes, never the
// spec's contents; the Agent's hash check refuses them).
//
// RETRY: the submission is idempotent on the SPEC BYTES (ADR-038 §2). A
// random salt makes every run a NEW workload -- so a retry after a partial
// delivery MUST pass the original --salt-hex: the same bytes hash to the
// same commitment, schedule_workload returns the same decision, and the
// re-PUT finds the first locator's copy already held (409 = delivered).
// Without --salt-hex a re-run submits a different workload.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/internal/tenantsecrets"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/walletlogin"
	"github.com/openinfra/network/pkg/tenantclient"
)

// pinnedImage matches an OCI reference pinned by a lowercase sha256 digest
// (ADR-052 §1; the same shape as internal/workloadapi's digestImage).
var pinnedImage = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?@sha256:[a-f0-9]{64}$`) // IP1: the image name is validated strictly.

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tenantctl:", err)
		var exit exitCodeError
		if errors.As(err, &exit) {
			os.Exit(exit.code)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "account" {
		return runAccount(args[1:])
	}
	if len(args) > 0 && args[0] == "mesh" {
		return runMesh(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "login-sign" {
		return runLoginSign(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "secrets" {
		return runSecrets(args[1:], os.Stdin, os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "images" {
		return runImages(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "logs-grant" {
		return runLogsGrant(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "object" {
		return runObject(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "s3" {
		return runS3(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "schedule-group" {
		return runScheduleGroup(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "put-envelope" {
		return runPutEnvelope(args[1:])
	}
	if len(args) > 0 && args[0] == "secret-update" {
		return runSecretUpdate(args[1:])
	}
	if len(args) > 0 && args[0] == "status" {
		return runStatus(args[1:])
	}
	if len(args) > 0 && args[0] == "stop" {
		return runStop(args[1:])
	}
	if len(args) > 0 && args[0] == "call" {
		return runCall(args[1:], os.Stdin, os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "logs" {
		return runLogs(args[1:])
	}
	if len(args) > 0 && (args[0] == "write-grant" || args[0] == "put-granted") {
		return runWriteGrant(args[0], args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "keys" {
		return runKeys(args[1:])
	}
	if len(args) > 0 && args[0] == "keystore" {
		return runKeystore(args[1:])
	}
	if len(args) > 0 && args[0] == "queue" {
		return runQueue(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "ingress" {
		return runIngress(args[1:])
	}
	if len(args) > 0 && args[0] == "own-domain" {
		return runOwnDomain(args[1:])
	}
	if len(args) > 0 && args[0] == "snapshot" {
		return runSnapshot(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "escrow" {
		return runEscrow(args[1:], os.Stdin, os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "abandon" {
		return runAbandon(args[1:], os.Stdin, os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "database" {
		return runDatabase(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "function" {
		return runFunction(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "functions" {
		return runFunctions(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "image-key" {
		return runImageKey(args[1:], os.Stdout)
	}
	if len(args) == 0 || args[0] != "submit" {
		fmt.Fprintln(os.Stderr, `usage: tenantctl submit --wallet <seed-file> --chain <json-rpc> --mailboxes <url[,url]> --image <ref> --cpu-millicores <n> --ram-mb <n> --storage-gb <n> --duration-blocks <n> [flags]`)
		fmt.Fprintln(os.Stderr, "   or: tenantctl account --wallet <seed-file>   (prints the tenant's chain account -- fund it first: deployments/scripts/fund-dev-providers.sh)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl login-sign --wallet <seed-file> --nonce <hex>   (signs a dashboard login challenge -- ADR-014 Amendment 1)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl put-envelope --wallet <seed-file> --chain <json-rpc> --mailbox <url> --lease-id <n> --envelope <file>   (signs + PUTs an already-sealed envelope -- ADR-045 Amendment 1)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl status --chain <json-rpc> --lease-id <n>   (reads the lease at the finalized head; no wallet needed)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl mesh add|remove|status ...   (a private network between your own leases -- ADR-065)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl stop --wallet <seed-file> --chain <json-rpc> --lease-id <n>   (the tenant's own signed request_completion, ADR-045 §5 / K5)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl call --call-hex <hex> --wallet <seed-file> --chain <json-rpc>   (decodes a call against the tenant manifest, shows it, signs and submits only after you type yes)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl keystore new --out <file> | tenantctl keystore migrate --wallet <seed-file>   (encrypted wallet keystore, ADR-062 §3.2)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl image-key new --out <file>   (the tenant's composite key for signing workload images -- ADR-052 §4)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl secrets init|phrase|recover --root <seed-file>   (the tenant secrets root of ADR-051: create it, show its recovery phrase, or rebuild it from the phrase)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl object key|put|get|ls|rm|audit|repair|prune|seal   (encrypted objects on providers' storage nodes, ADR-068)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl s3 credentials|serve   (S3 gateway on this machine over the same objects, loopback only, ADR-068 §8)")
		fmt.Fprintln(os.Stderr, "   or: tenantctl snapshot keygen|create|verify|restore|run|prune   (tenant snapshots and backups, ADR-057)")
		if len(args) > 0 {
			return fmt.Errorf("unknown subcommand %q (only `submit`, `account`, `login-sign`, `put-envelope`, `status`, `stop`, `call`, `keystore`, `secrets`, `object`, `queue`, `snapshot` and `logs` exist)", args[0])
		}
		return errors.New("a subcommand is required (`submit`, `account`, `login-sign`, `put-envelope`, `keystore` or `secrets`)")
	}

	flags := flag.NewFlagSet("tenantctl submit", flag.ExitOnError)
	genesisOpts := genesisFlags(flags)
	walletPath := flags.String("wallet", "", "the tenant's 32-byte Ed25519 seed file (the wallet that signs the request and becomes the lease's consumer)")
	signerMode := flags.String("signer-mode", "", "optional signer policy (ADR-052 amendment 2): any or all; needs --signer-key-ids, --image-key, --provider-account and --signer-statement-mailboxes")
	signerKeyIDs := flags.String("signer-key-ids", "", "comma-separated 32-byte hex signer key ids, one to four: the BLAKE2b-256 of each signer's composite public key")
	signerProvider := flags.String("provider-account", "", "the provider's account (hex) the spec is for: its signer statement is read and checked before payment, and the provider the chain chooses is checked again before the spec is delivered")
	signerMailboxes := flags.String("signer-statement-mailboxes", "", "comma-separated mailbox URLs that serve the provider's signer statement, each named once: the newest valid statement must say it enforces, and a majority must answer yes")
	imageKeyPath := flags.String("image-key", "", "optional: the composite image signing key (tenantctl image-key new); signs the image digest into the spec (ADR-052 §4)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint; a comma-separated list is tried in order with bounded failover (ADR-064 §4)")
	mailboxesRaw := flags.String("mailboxes", "", "comma-separated mailbox locators (at most two, ADR-045 §4): the delivery argument AND the PUT targets")
	image := flags.String("image", "", "the workload image, pinned as name@sha256:<digest> (a tag is refused)")
	vmImageURL := flags.String("vm-image-url", "", "a VM workload (ADR-033): the qcow2 image as an https URL. Use it instead of --image, with --vm-image-sha256 and --requires-vm")
	vmImageSHA := flags.String("vm-image-sha256", "", "a VM workload: the qcow2 image's SHA-256, 64 lowercase hex; the provider's Agent checks it before boot")
	imageLayers := flags.String("image-layers", "", "ordinary container from the lease's image layers (ADR-077): the layers' manifest digest sha256:<hex>; --image must be pinned to it. The provider must have image layers on, or the workload does not start")
	workloadID := flags.String("workload-id", "", "the workload id (a UUID -- the contract internal/workloadapi enforces and the Agent's deploy gate checks; default: a random uuid)")
	cpuMillicores := flags.Uint("cpu-millicores", 0, "the declared CPU requirement in millicores (bounds the Agent's enforcement -- check 3)")
	ramMB := flags.Uint64("ram-mb", 0, "the declared RAM requirement in MB")
	storageGB := flags.Uint64("storage-gb", 0, "the declared storage requirement in GB")
	durationBlocks := flags.Uint("duration-blocks", 0, "the lease term in blocks")
	profile := flags.Uint("profile", 1, "the scheduling profile (shared.proto's WorkloadProfile values)")
	zone := flags.String("zone", "", "the required zone (\"\" = no zone constraint)")
	minReputation := flags.Uint("min-reputation-bps", 0, "the reputation floor in basis points (0 = none)")
	requiresVM := flags.Bool("requires-vm", false, "require a VM-capable provider (fail-closed candidate set)")
	egressMbps := flags.Int("egress-mbps", 0, "the egress limit to declare (Mbps): the provider drops what the workload sends over it, and also slows what it receives to the same rate. NOT ENFORCED where the provider's Agent cannot run tc, as on the local Compose stack. 0 means no limit")
	gpuCount := flags.Int("gpu-count", 0, "whole GPUs the Agent must assign (0 = none). The chain only schedules on a provider with that many free")
	saltHex := flags.String("salt-hex", "", "the spec's 32-byte salt in hex (default: generated; PASS THE ORIGINAL ON RETRY -- the same bytes are the same request)")
	waitSeconds := flags.Int("wait-secs", 120, "how long to wait for the finalized scheduling decision")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint whose answers are NOT verified against finalized headers (ADR-062 §4 Stage A; prints a warning on every run)")
	noDeliver := flags.Bool("no-deliver", false, "schedule + wait + seal, but skip the mailbox PUTs (test/tooling mode: the envelope is printed; result.Locators stays empty)")
	mailboxCA := flags.String("mailbox-ca", "", "with https:// mailboxes: the PEM certificate of each mailbox of --mailboxes, one file or one per mailbox in order")
	allowHTTPMailboxes := flags.Bool("allow-http-mailboxes", false, "development only: accept plain http mailboxes for the log grant (off by default; a test stack only)")
	logsFlag := flags.Bool("logs", false, "give the workload's log objects a write grant at submit (refused until the log reader's checks are merged)")
	logDayBytes := flags.Uint64("log-day-bytes", 0, "with --logs: the most bytes the logs may write per day (required, above zero; writing stops at the limit, the workload goes on)")
	logTotalBytes := flags.Uint64("log-total-bytes", 0, "with --logs: the most bytes the logs may write in total (required, above zero)")
	logKey := flags.String("log-key", "", "with --logs: the wallet's own seed file, which signs the log grant (its grant key comes from `tenantctl object grant-key`)")
	logObservationKey := flags.String("log-observation-key", "", "with --logs: your observation public key file, which the logs are sealed to; "+observationKeyHelp)
	logCopy := flags.String("log-copy", "", "with --logs: where the grant copy is saved (default logs-grant-<lease>.json)")
	logStreams := flags.String("log-streams", "stdout,stderr", "with --logs: the streams the grant covers, stdout, stderr and/or metrics (metrics only when you want the Agent's samples read)")
	tsiSeedPath := flags.String("tsi-seed", "", "the tenant's 64-byte composite TSI seed file (ADR-050 §1); its public key is sealed into the spec so the Agent can verify SecretUpdates for this workload")
	functionImage := flags.String("function-image", "", "a serverless function (ADR-061 Stage 1): the image as name@sha256:<64 hex>; replaces --image")
	functionMemoryMB := flags.Uint("function-memory-mb", 0, "the function's memory, 1..=512 MiB (ADR-061 Q3)")
	functionMaxDurationMs := flags.Uint64("function-max-duration-ms", 0, "the function's max duration in ms (0 = the Agent's default, at most 300000)")
	databaseDir := flags.String("database-dir", "", "a managed database (ADR-058): the directory of its keys, written by `tenantctl database create`; the spec carries the database block and its three secrets")
	connectDir := flags.String("database-connect-dir", "", "a customer container that connects to a managed database: the database's directory; its connection string, pin and password go in as three sealed secrets (db-connection, db-pin, db-password), read-only, never in clear (ADR-051 §3)")
	connectAddress := flags.String("database-connect-address", "", "an address for the connection, optional: without it the string names the database only")
	var secretFlags repeatedFlag
	flags.Var(&secretFlags, "secret", "a deploy-time secret NAME=FILE (repeatable, ADR-051): the file's bytes are written to the workload's read-only secret mount; at most 16, 64 KiB each, and the sealed spec must fit one 256 KiB envelope")
	var volumeFlags repeatedFlag
	flags.Var(&volumeFlags, "volume", "a volume to mount, <volume-uuid>:<mount-path> (repeatable): the provider's Agent creates it for your account, and only your leases there can mount it (a container only, not a VM, function or database)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl submit --wallet <seed-file> --chain <json-rpc> --mailboxes <url[,url]> --image <ref> --cpu-millicores <n> --ram-mb <n> --storage-gb <n> --duration-blocks <n> [flags]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}

	// Required inputs, checked before anything is dialled.
	var missing []string
	if *walletPath == "" {
		missing = append(missing, "--wallet")
	}
	if *chainRPC == "" {
		missing = append(missing, "--chain")
	}
	if *mailboxesRaw == "" {
		missing = append(missing, "--mailboxes")
	}
	if err := logsRefusal(*logsFlag, os.Getenv(logsSwitchVar)); err != nil {
		return err
	}
	var heldRerun *heldLeaseError
	var logStreamsMask uint8
	var logPublicKey ed25519.PublicKey
	if *logsFlag {
		// Before anything is paid: a wrong name or limits without room must not leave a paid lease without its grant.
		mask, err := parseStreams(*logStreams)
		if err != nil {
			return fmt.Errorf("--log-streams: %w", err)
		}
		logStreamsMask = mask
		if err := checkMetricsRoom(mask, *logDayBytes, *logTotalBytes, uint64(*durationBlocks), io.Discard); err != nil {
			return err
		}
		if err := logsGrantLimits(*logDayBytes, *logTotalBytes); err != nil {
			return err
		}
		if *logKey == "" {
			return errors.New("--logs needs --log-key (the wallet's own seed file)")
		}
		if *logObservationKey == "" {
			return errors.New("--logs needs --log-observation-key (your observation public key file); " + observationKeyHelp)
		}
		if _, err := loadObservationPublicKey(*logObservationKey); err != nil {
			return fmt.Errorf("--log-observation-key: %w (refused before paying)", err)
		}
		if *noDeliver {
			return errors.New("--logs cannot be combined with --no-deliver: the grant goes to the mailboxes after placement")
		}
		if *workloadID == "" || *saltHex == "" {
			return errors.New("--logs needs --workload-id and --salt-hex: the record of the submit holds them, so a rerun is the same request")
		}
		// The id names the record's file, which is written before the order is.
		if err := tenantclient.ValidateWorkloadID(*workloadID); err != nil {
			return fmt.Errorf("--workload-id: %w", err)
		}
		if err := logsMailboxCheck(*mailboxesRaw, *allowHTTPMailboxes); err != nil {
			return err
		}
		if logPublicKey, err = logsGrantPreflight(*chainRPC, *trustRPC, *mailboxesRaw, *mailboxCA, *allowHTTPMailboxes,
			*logKey, preflightCopyPath(*logCopy), os.Stderr); err != nil {
			return err
		}
		fingerprint, err := logsFingerprint(map[string]any{
			"image": *image, "vm_image_url": *vmImageURL, "image_layers": *imageLayers,
			"duration_blocks": *durationBlocks, "cpu_millicores": *cpuMillicores, "ram_mb": *ramMB,
			"storage_gb": *storageGB, "profile": *profile, "zone": *zone, "min_reputation_bps": *minReputation,
			"requires_vm": *requiresVM, "egress_mbps": *egressMbps, "gpu_count": *gpuCount,
		})
		if err != nil {
			return err
		}
		if err := recordLogsSubmit(logsRecordPath(*workloadID), logsRecord{WorkloadID: *workloadID, Salt: strings.ToLower(*saltHex), Fingerprint: fingerprint}); err != nil {
			var held heldLeaseError
			if !errors.As(err, &held) {
				return err
			}
			// The lease is already scheduled: nothing is paid again. The rerun checks the lease on the chain and
			// delivers the saved envelope, below, once the chain client exists.
			heldRerun = &held
		}
	}
	var function *tenantclient.FunctionInputs
	if *functionImage != "" || *functionMemoryMB != 0 || *functionMaxDurationMs != 0 {
		// A function spec: its image is the digest-pinned function image, and --image is not used.
		if *image != "" {
			return fmt.Errorf("a function takes --function-image, not --image")
		}
		if *functionImage == "" {
			missing = append(missing, "--function-image")
		}
		if *functionMemoryMB == 0 {
			missing = append(missing, "--function-memory-mb")
		}
		if *functionMemoryMB > tenantclient.MaxFunctionMemoryMB {
			return fmt.Errorf("--function-memory-mb must be 1..=%d", tenantclient.MaxFunctionMemoryMB)
		}
		function = &tenantclient.FunctionInputs{
			ImageDigest:   *functionImage,
			MemoryMB:      uint32(*functionMemoryMB),
			MaxDurationMs: *functionMaxDurationMs,
		}
		// Refused here, before the wallet is read and anything is dialled.
		if len(missing) == 0 {
			if err := tenantclient.ValidateFunction(*function); err != nil {
				return fmt.Errorf("--function-*: %w", err)
			}
		}
	} else if *image == "" && *vmImageURL == "" {
		missing = append(missing, "--image (or --vm-image-url for a VM)")
	}
	// A VM and a container are never mixed: the spec's runtime and the chain's requires_vm must
	// agree, so a provider cannot run the same signed item as the other kind.
	if (*vmImageURL != "" || *vmImageSHA != "") && *image != "" {
		return errors.New("a VM takes --vm-image-url, not --image")
	}
	if (*vmImageURL != "") != *requiresVM {
		return errors.New("a VM needs both --vm-image-url and --requires-vm; a container takes --image and no --requires-vm")
	}
	var vm *tenantclient.VMInputs
	if *vmImageURL != "" {
		vm = &tenantclient.VMInputs{ImageURL: *vmImageURL, ImageSHA256: *vmImageSHA}
		if err := tenantclient.ValidateVM(*vm); err != nil {
			return fmt.Errorf("--vm-image-url / --vm-image-sha256: %w", err)
		}
	}
	if vm != nil {
		// VH51: the Agent's VM runs whole vCPUs and no GPU; refused here, before anything is signed.
		if err := vmResources(uint64(*cpuMillicores), *gpuCount); err != nil {
			return err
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
	// Checked on the int itself, before the int32 conversion could wrap it.
	if *gpuCount < 0 || *gpuCount > tenantclient.MaxGPUsPerWorkload {
		return fmt.Errorf("--gpu-count must be between 0 and %d", tenantclient.MaxGPUsPerWorkload)
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flags: %s", strings.Join(missing, ", "))
	}
	// FC2: the lease covers every slot the function may run at once. The Agent refuses a function
	// whose slots its lease does not cover, so the tenant is told here, before anything is sent.
	if function != nil {
		need := uint64(tenantclient.FunctionSlots) * uint64(*functionMemoryMB)
		if *ramMB < need {
			return fmt.Errorf("--ram-mb must cover the function's %d slots: %d x --function-memory-mb %d = %d MB, got %d (the Agent refuses a function whose slots its lease does not cover)",
				tenantclient.FunctionSlots, tenantclient.FunctionSlots, *functionMemoryMB, need, *ramMB)
		}
	}

	// #319: --workload-id must be a UUID, checked before the wallet is read
	// and anything is dialled -- the system-wide contract (internal/
	// workloadapi's uuid.Parse; the Agent executor's deploy gate) refuses
	// any other form, and submitting one would only be refused at the
	// Agent's deploy gate after scheduling + delivery. An EMPTY flag is
	// not refused here: it means "generate a random uuid-v4-shaped id"
	// (newWorkloadID), which satisfies the contract by construction.
	if *workloadID != "" {
		if err := tenantclient.ValidateWorkloadID(*workloadID); err != nil {
			return err
		}
	}

	// ADR-052 Stage 0: the Agent refuses a tag-only image, because a tag can
	// move after the spec is signed. Refuse it here too, before the wallet is
	// read, with the same shape internal/workloadapi enforces (digestImage).
	if function == nil && vm == nil && !pinnedImage.MatchString(*image) {
		return errors.New("--image must be pinned as name@sha256:<64 lowercase hex>, not a tag (resolve it with: docker inspect --format '{{index .RepoDigests 0}}' <ref>)")
	}

	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	if *logsFlag {
		if err := checkLogKeyIsTheWallet(logPublicKey, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)); err != nil {
			return fmt.Errorf("--log-key: %w (refused before paying)", err)
		}
	}

	locators := splitLocators(*mailboxesRaw)
	if len(locators) == 0 || len(locators) > tenantclient.MaxDeliveryLocators {
		return fmt.Errorf("--mailboxes needs between 1 and %d locators (ADR-045 §4), got %d",
			tenantclient.MaxDeliveryLocators, len(locators))
	}
	// Checked here, before anything is paid: a locator the provider cannot fetch would be paid for and written on chain.
	if err := checkDeliveryLocators(locators); err != nil {
		return err
	}
	// An https mailbox is verified against its own --mailbox-ca certificate, for the envelope and for the grant,
	// and a submit without it is refused here, before anything is paid.
	locatorClients, err := mailboxClients(*mailboxesRaw, *mailboxCA)
	if err != nil {
		return fmt.Errorf("%w (refused before paying)", err)
	}

	var explicitSalt []byte
	if *saltHex != "" {
		explicitSalt, err = hex.DecodeString(*saltHex)
		if err != nil {
			return fmt.Errorf("--salt-hex is not hex: %w", err)
		}
		if len(explicitSalt) != tenantclient.SaltLen {
			return fmt.Errorf("--salt-hex must be %d bytes, got %d", tenantclient.SaltLen, len(explicitSalt))
		}
	}

	volumes, err := parseVolumeFlags(volumeFlags)
	if err != nil {
		return err
	}
	secrets, err := readSecretFlags(secretFlags)
	if err != nil {
		return err
	}
	if *connectDir != "" {
		token := *connectAddress
		if token == "" {
			token = nameOnly
		}
		connection, err := connectionSecrets(*connectDir, token)
		if err != nil {
			return err
		}
		secrets = append(secrets, connection...)
	}
	var database *tenantclient.DatabaseInputs
	// With a database block the managed container is the lease's only container, so the lease's limits
	// are the database's own limits.
	specCPU := float32(*cpuMillicores) / 1000.0
	var dbFiles *tenantdbkeys.Files
	if *databaseDir != "" {
		// The keys are read from the directory they were written to, before anything is sent.
		if function != nil || len(secrets) > 0 {
			return errors.New("--database-dir takes no --function-* and no --secret: the database's three secrets come from its directory")
		}
		if err := refuseRemovedDirectory(*databaseDir); err != nil {
			return err
		}
		if *noDeliver {
			return errors.New("--no-deliver takes no --database-dir: a database's record is made before its spec is delivered")
		}
		files, err := tenantdbkeys.ReadFiles(*databaseDir)
		if err != nil {
			return err
		}
		dbFiles = &files
		// DP127: a provider may refuse a database, so the customer reads the notice before anything is paid.
		fmt.Println(databaseProviderNotice())
		fmt.Println(databaseRecordNotice())
		if *storageGB > 1<<20 || *ramMB > 1<<40>>20 {
			return errors.New("--storage-gb or --ram-mb is out of range for a database")
		}
		specCPU = tenantclient.DatabaseSpecCPUCores
		database = &tenantclient.DatabaseInputs{
			Image:        *image,
			StorageBytes: *storageGB << 30,
			MemoryBytes:  int64(*ramMB) << 20,
			NanoCPUs:     int64(*cpuMillicores) * 1_000_000,
			PidsLimit:    256,
			ServerKey:    files.Pin,
			GroupID:      files.GroupID[:],
		}
		secrets = []tenantsecrets.Secret{
			{Name: "server.crt", Value: files.ServerCertPEM},
			{Name: "server.key", Value: files.ServerKeyPEM},
			{Name: "scram_verifier", Value: files.Verifier},
		}
	}
	// The TSI public key is derived from the seed file; the seed itself never
	// leaves this process and is never logged (ADR-051 §3, ADR-050 §1).
	var tsiPublicKey []byte
	if *tsiSeedPath != "" {
		tsiSeed, err := compositesig.ReadCompositeSeedFile(*tsiSeedPath)
		if err != nil {
			return fmt.Errorf("read --tsi-seed: %w", err)
		}
		defer zeroBytes(tsiSeed)
		tsiKey, err := compositesig.NewPrivateKey(compositesig.Composite65, tsiSeed)
		if err != nil {
			return fmt.Errorf("derive the TSI key from --tsi-seed: %w", err)
		}
		tsiPublicKey = tsiKey.PublicKey()
		tsiKey.Wipe()
	} else if len(secrets) > 0 {
		fmt.Fprintln(os.Stderr, "warning: --secret without --tsi-seed: this workload's secrets cannot be rotated")
	}

	workload := *workloadID
	if workload == "" {
		workload = newWorkloadID()
	}

	chainEndpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(chainEndpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(chainEndpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// A connecting container is useful on the database's provider only, so that provider is known before anything is paid.
	var databaseProvider [32]byte
	if *connectDir != "" {
		databaseProvider, err = databaseLeaseProvider(ctx, client, *connectDir)
		if err != nil {
			return fmt.Errorf("--database-connect-dir: %w (nothing was paid by this run)", err)
		}
		fmt.Println("notice: " + connectProviderNotice(databaseProvider))
	}

	// grantLogs issues the log grant of a lease that is placed and delivered. Its failure leaves the workload
	// running; the command that issues the grant again is printed with the lease id.
	grantLogs := func(leaseID uint64) error {
		copyPath := *logCopy
		if copyPath == "" {
			copyPath = fmt.Sprintf("logs-grant-%d.json", leaseID)
		}
		grant := logsGrantOptions{
			wallet: *walletPath, key: *logKey, chain: *chainRPC, mailboxes: *mailboxesRaw, copyPath: copyPath,
			lease: leaseID, dayBytes: *logDayBytes, totalBytes: *logTotalBytes,
			allowHTTP: *allowHTTPMailboxes, mailboxCA: *mailboxCA, trustRPC: *trustRPC, streams: logStreamsMask, observationKey: *logObservationKey,
		}
		if err := issueLeaseLogGrant(ctx, grant, *genesisOpts, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "the lease %d is placed and its workload runs, but its log grant was not issued: %v\n", leaseID, err)
			fmt.Fprintf(os.Stderr, "issue it again with: %s\n", logsGrantRetryCommand(leaseID, logsGrantRetry{
				logKey: *logKey, chain: *chainRPC, mailboxes: *mailboxesRaw, dayBytes: *logDayBytes, totalBytes: *logTotalBytes,
				streams:   retryStreams(logStreamsMask),
				allowHTTP: *allowHTTPMailboxes, trustRPC: *trustRPC, mailboxCA: *mailboxCA, genesis: genesisOpts.Explicit,
				copyPath: copyPath, observationKey: *logObservationKey,
			}))
			return exitCodeError{code: 4, msg: fmt.Sprintf("lease %d placed without its log grant", leaseID)}
		}
		return nil
	}

	// The salt is derived from the tenant key, the chain's genesis and the
	// workload id (ADR-045 Amendment 4), so a retry needs only the seed and the
	// id. --salt-hex is an explicit override for a salt the tenant keeps.
	genesis, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr)
	if err != nil {
		return err
	}
	// After a rotation the client acts for the lease's account, so the balance and the held rerun read the
	// account, not the new key alone (ADR-045 Amendment 12).
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	if heldRerun != nil {
		return redeliverHeldRerun(ctx, client, genesis, ed25519.NewKeyFromSeed(seed), *heldRerun, pendingDeliveryPath(*workloadID), *mailboxCA, *mailboxesRaw, grantLogs)
	}
	ownAccount, err := tenantclient.AccountFromSeed(seed)
	if err != nil {
		return err
	}
	salt, err := resolveSubmitSalt(explicitSalt, seed, genesis, workload, *workloadID != "", *walletPath, client.Account() != ownAccount, os.Stderr)
	if err != nil {
		return err
	}
	if len(salt) != tenantclient.SaltLen {
		return fmt.Errorf("the spec salt must be %d bytes", tenantclient.SaltLen)
	}

	// The workload id is printed before anything is sent: without it a rerun is not the same request.
	fmt.Printf("workload_id:  %s\n", workload)

	// The image signature is randomised, so a rerun reuses the one this salt saved. The record keeps the
	// spec hash too, and a rerun whose spec differs is refused before anything is paid.
	var imageSignatures []*agentv1.ImageSignature
	var record submitRecord
	var recordPath string
	var stored submitRecord
	var storedFound bool
	// The record sits beside the wallet's real file, so a symlink or another path to the same wallet finds it.
	resolvedWallet, err := filepath.EvalSymlinks(*walletPath)
	if err != nil {
		return fmt.Errorf("resolve the wallet path: %w", err)
	}
	recordPath = submitRecordPath(resolvedWallet, salt)
	if err := refuseRerunWithoutImageKey(recordPath, *imageKeyPath != ""); err != nil {
		return err
	}
	record = submitRecord{Salt: hex.EncodeToString(salt), WorkloadID: workload}
	// Every submit looks for the record, so a plain rerun after a --logs submit is checked too.
	stored, storedFound, err = loadSubmitRecord(recordPath, salt)
	if err != nil {
		return err
	}
	if *imageKeyPath != "" {
		var signature *agentv1.ImageSignature
		if storedFound && stored.ImageSignature != "" {
			signature, err = decodeImageSignature(stored.ImageSignature)
		} else {
			imageKey, keyErr := tenantclient.LoadImageSigningKey(*imageKeyPath)
			if keyErr != nil {
				return keyErr
			}
			signature, err = tenantclient.SignImageDigest(imageKey, *image)
		}
		if err != nil {
			return err
		}
		encoded, err := encodeImageSignature(signature)
		if err != nil {
			return err
		}
		record = submitRecord{Salt: hex.EncodeToString(salt), ImageSignature: encoded, WorkloadID: workload}
		imageSignatures = append(imageSignatures, signature)
	}

	// Each value is checked against the width the wire carries it in, so an
	// out-of-range flag is refused here and never truncated into another value.
	cpu, err := checkedUint("--cpu-millicores", uint64(*cpuMillicores), 1<<32-1)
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
	duration, err := checkedUint("--duration-blocks", uint64(*durationBlocks), 1<<32-1)
	if err != nil {
		return err
	}
	ramV, err := asInt64("--ram-mb", *ramMB)
	if err != nil {
		return err
	}
	egress, err := checkedInt("--egress-mbps", int64(*egressMbps), 0, 1<<31-1)
	if err != nil {
		return err
	}
	gpus, err := checkedInt("--gpu-count", int64(*gpuCount), 0, 1<<31-1)
	if err != nil {
		return err
	}

	// DK1: with a database block the workload takes 1 millicore and 1 MB; the block takes the database's
	// limits from the flags; the lease declares the sum. The Agent's commitment check (DP8) then holds.
	declaredCPU, declaredRAM, specRAM := uint32(cpu), *ramMB, ramV
	if database != nil {
		declaredCPU, declaredRAM, specRAM = declaredCPU+1, declaredRAM+1, 1
	}
	// ADR-052 amendment 2: a signer policy is checked before anything is paid. Refused, nothing is funded.
	if *signerMode != "" && (vm != nil || database != nil) {
		return tenantclient.ErrSignerPolicyKind
	}
	signerPolicy, checkProvider, err := signerPolicyFromFlags(ctx, client, genesis, *signerMode, *signerKeyIDs, *signerProvider, *signerMailboxes, imageSignatures)
	if err != nil {
		return fmt.Errorf("%w (nothing was paid by this run)", err)
	}
	if *connectDir != "" {
		checkProvider = sameProviderCheck(databaseProvider, checkProvider)
	}
	spec := tenantclient.SpecInputs{
		ImageSignerPolicy: signerPolicy,
		WorkloadID:        workload,
		Image:             *image,
		Volumes:           volumes,
		VM:                vm,
		ImageLayersDigest: *imageLayers,
		Function:          function,
		Database:          database,
		CPUCores:          specCPU,
		MemoryMB:          specRAM,
		EgressMbps:        int32(egress),
		GPUCount:          int32(gpus),
		Runtime:           runtimeOf(vm),
		Secrets:           secrets,
		TSIPublicKey:      tsiPublicKey,
		ImageSignatures:   imageSignatures,
	}
	// Every submit records its spec before it pays so a rerun with a changed option is refused.
	var orderHash [32]byte
	{
		specBytes, err := tenantclient.BuildSpecBytes(spec, salt)
		if err != nil {
			return err
		}
		specHash, err := tenantclient.SpecHash(specBytes)
		if err != nil {
			return err
		}
		orderHash = specHash
		if storedFound {
			if err := checkSubmitRecord(stored, specHash); err != nil {
				return err
			}
		} else {
			record.SpecHash = hexOf32(specHash)
			won, err := publishSubmitRecord(recordPath, record)
			if err != nil {
				return err
			}
			if !won {
				return errors.New("another submit with these flags saved its record at the same moment: nothing was paid by this run; run again with the same flags and --workload-id " + workload)
			}
		}
	}
	// A --logs submit checks the storage nodes before it pays: a grant needs two.
	if *logsFlag {
		if err := logsNodeCheck(ctx, *chainRPC, *genesisOpts, *mailboxesRaw, *mailboxCA, *allowHTTPMailboxes); err != nil {
			return err
		}
	}
	var beforeDelivery func(context.Context, uint64, tenantclient.FinalizedLease) error
	if dbFiles != nil {
		if err := databaseBalanceCheck(ctx, client, orderHash, len(locators), os.Stdout); err != nil {
			return err
		}
		if err := claimDatabaseDirectory(*databaseDir, orderHash); err != nil {
			return err
		}
		beforeDelivery = databaseEpochStep(client, *databaseDir, dbFiles.GroupID, [32]byte(dbFiles.Pin), os.Stdout)
	}
	result, err := tenantclient.Submit(ctx, client, tenantclient.SubmitOptions{
		BeforeDelivery: beforeDelivery,
		Spec:           spec,
		Salt:           salt,
		Params: tenantclient.ScheduleParams{
			Profile:          uint8(profileV),
			CPUMillicores:    declaredCPU,
			RAMMB:            declaredRAM,
			StorageGB:        *storageGB,
			GPUCount:         uint8(*gpuCount),
			Zone:             *zone,
			MinReputationBps: uint16(reputation),
			RequiresVM:       *requiresVM,
			DurationBlocks:   uint32(duration),
			DeliveryLocators: locators,
		},
		WaitTimeout:    time.Duration(*waitSeconds) * time.Second,
		PollInterval:   time.Second,
		NoDeliver:      *noDeliver,
		LocatorClients: locatorClients,
		CheckProvider:  checkProvider,
	})

	if *databaseDir != "" && result.LeaseID != 0 {
		if werr := writeDatabaseLease(*databaseDir, result.LeaseID, result.SpecHash); werr != nil {
			return fmt.Errorf("the order is placed (lease %d) but its lease file is not written: %w", result.LeaseID, werr)
		}
	}

	// Report what landed, whatever the outcome (a scheduling decision that
	// exists but a delivery that failed is reported as such -- never a
	// silent partial success).
	if result.LeaseID != 0 {
		fmt.Printf("lease:        %d\n", result.LeaseID)
		fmt.Printf("provider:     %x\n", result.Provider)
		fmt.Printf("check it:     tenantctl status --chain <rpc> --lease-id %d (it says what to do if the lease does not start)\n", result.LeaseID)
		if errors.Is(err, errOtherProvider) {
			return fmt.Errorf("%w\n%s", err, otherProviderAdvice(result.LeaseID))
		}
		if errors.Is(err, tenantclient.ErrProviderRefused) {
			return fmt.Errorf("%w\n%s", err, signerRefusalMoney(result.LeaseID, workload))
		}
		if len(volumes) > 0 {
			fmt.Println(volumeRetentionNotice)
		}
		if *logsFlag {
			// An envelope that was never made is not kept and the lease is not marked: a rerun then goes through
			// Submit again with the same salt, which finds the same decision and pays nothing twice.
			if len(result.Envelope) == 0 || len(result.Signature) == 0 {
				return unmadeEnvelopeError(result.LeaseID, *workloadID, err)
			}
			// The sealed envelope is kept before anything is delivered, so a failed PUT is redelivered by a rerun.
			pending := pendingDelivery{LeaseID: result.LeaseID, Envelope: result.Envelope, Signature: result.Signature, Locators: locators}
			if err := savePendingDelivery(pendingDeliveryPath(*workloadID), pending); err != nil {
				return fmt.Errorf("lease %d is scheduled, but its envelope could not be kept, so nothing was delivered: %w", result.LeaseID, err)
			}
			// The lease goes into the record first, so a rerun never pays for a second lease.
			if err := markLogsLease(logsRecordPath(*workloadID), result.LeaseID); err != nil {
				fmt.Fprintf(os.Stderr, "warning: the lease is not in the record: %v\n", err)
			}
		}
	}
	if result.LeaseID != 0 && *connectDir != "" {
		token := *connectAddress
		if token == "" {
			token = nameOnly
		}
		if err := recordConnectedLease(*connectDir, result.LeaseID, token); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the lease is not recorded in %s: %v\n", *connectDir, err)
		}
		if err := os.WriteFile(joinPath(*connectDir, currentAddressFile), []byte(token+"\n"), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the current address is not recorded in %s: %v\n", *connectDir, err)
		}
	}
	if result.SpecHash != ([32]byte{}) {
		fmt.Printf("spec_hash:    %x\n", result.SpecHash)
	}
	if err != nil {
		return fmt.Errorf("%w (re-run with --workload-id %s and the same flags: nothing is paid twice)", err, workload)
	}
	for _, locator := range result.Locators {
		if locator.Err != nil {
			fmt.Printf("delivery:     %s -> FAILED (%v)\n", locator.Locator, locator.Err)
		} else {
			fmt.Printf("delivery:     %s -> HTTP %d\n", locator.Locator, locator.StatusCode)
		}
	}
	if *noDeliver {
		// The test/tooling mode: the sealed envelope, printed for the
		// caller (the E2E mismatch row PUTs a DIFFERENT envelope -- this one
		// stays in hand).
		fmt.Printf("envelope:     %s\n", hex.EncodeToString(result.Envelope))
		return nil
	}
	if !result.DeliveryComplete() {
		return fmt.Errorf("the lease is scheduled but delivery is incomplete: re-run with --workload-id %s and the same flags to retry (the mailbox holds one envelope per lease; a 409 on re-PUT means already delivered)", workload)
	}
	if *logsFlag {
		if err := os.Remove(pendingDeliveryPath(*workloadID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the envelope is delivered, but its pending copy could not be removed: %w", err)
		}
		// The grant goes after placement and after the envelope.
		if err := grantLogs(result.LeaseID); err != nil {
			return err
		}
	}
	fmt.Printf("delivered:    %d envelope(s), %d bytes each\n", len(result.Locators), len(result.Envelope))
	return nil
}

// runAccount implements `tenantctl account --wallet <seed-file>`: it prints
// the tenant's 64-hex-char chain account (the public half of the wallet seed)
// and exits -- it never touches the chain. The same contract as
// `agent-cli account` (suite 80's shape): the dev funding script
// (deployments/scripts/fund-dev-providers.sh -- ADR-044 Amendment 1 rule 5's
// dev funding path) funds the tenant's ADR-046 §2 operational float (fees +
// schedule_workload's deposit) BEFORE `tenantctl submit`. A tenant has no
// join flow to fund at, and the Control Plane never funds it (rule 5; the
// owner's 2026-12-09 B2 decision, option 1).
func runAccount(args []string) error {
	if len(args) > 0 && args[0] == "public-key" {
		return runAccountPublicKey(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "balance" {
		return runAccountBalance(args[1:], os.Stdout)
	}
	flags := flag.NewFlagSet("tenantctl account", flag.ExitOnError)
	walletPath := flags.String("wallet", "", "the tenant's 32-byte Ed25519 seed file")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl account --wallet <seed-file>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" {
		return errors.New("missing required flag: --wallet")
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	account, err := tenantclient.AccountFromSeed(seed)
	if err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(account[:]))
	return nil
}

// runLoginSign implements `tenantctl login-sign --wallet <seed-file> --nonce
// <hex>`: it signs a dashboard login challenge (ADR-014 Amendment 1). The
// dashboard no longer keeps a key in the browser, so the person asks the
// console for a challenge, runs this against the same wallet seed `submit`
// uses (the dashboard account is therefore the tenant's chain account), and
// pastes the printed account and signature back. The seed is read here and
// never leaves the machine; only the public account and the signature are
// printed. Output is two `key: value` lines so the person can copy each.
func runLoginSign(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("tenantctl login-sign", flag.ContinueOnError)
	walletPath := flags.String("wallet", "", "the tenant's 32-byte Ed25519 seed file")
	nonceHex := flags.String("nonce", "", "the challenge nonce shown by the console, in hex")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl login-sign --wallet <seed-file> --nonce <hex>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" {
		return errors.New("missing required flag: --wallet")
	}
	if *nonceHex == "" {
		return errors.New("missing required flag: --nonce")
	}
	nonce, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(*nonceHex), "0x"))
	if err != nil || len(nonce) == 0 {
		return errors.New("--nonce must be the challenge nonce in hex, exactly as the console shows it")
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	account, err := tenantclient.AccountFromSeed(seed)
	if err != nil {
		return err
	}
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(seed), walletlogin.LoginMessage(nonce))
	fmt.Fprintf(out, "account: %s\nscheme: 0 (Ed25519)\nsignature: %s\n", hex.EncodeToString(account[:]), hex.EncodeToString(signature))
	return nil
}

// runPutEnvelope implements `tenantctl put-envelope --wallet <seed-file>
// --chain <json-rpc> --mailbox <url> --lease-id <n> --envelope <file>`: it
// signs an ALREADY-SEALED envelope with the tenant's key and PUTs it to one
// mailbox (ADR-045 Amendment 1: every PutEnvelope carries the lease
// consumer's signature -- the mailbox refuses any envelope the consumer has
// not signed). It exists for the envelopes `submit` does not deliver itself
// -- above all suite 70's mismatch row, where specseal builds an envelope
// whose spec is NOT the committed one: the consumer still signs it (the
// signature authorizes delivery of THESE bytes, it says nothing about the
// spec's contents), the mailbox accepts it, and the Agent's hash check is
// what refuses it. The genesis comes from the chain (the signature binds
// it), the lease id from the flag (the signature binds that too).
//
// Prints the mailbox's HTTP status ("HTTP <code>"); exits 0 only on a 2xx.
func runPutEnvelope(args []string) error {
	flags := flag.NewFlagSet("tenantctl put-envelope", flag.ExitOnError)
	genesisOpts := genesisFlags(flags)
	walletPath := flags.String("wallet", "", "the tenant's 32-byte Ed25519 seed file (the lease's consumer -- the signer)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint, or a comma-separated list tried in order (the signature binds its genesis)")
	mailboxURL := flags.String("mailbox", "", "the mailbox locator to PUT to (the base URL; the path is the mailbox's fixed surface)")
	leaseID := flags.Uint64("lease-id", 0, "the lease id the envelope binds to (the signature binds it)")
	envelopePath := flags.String("envelope", "", "the sealed envelope file (raw bytes -- exactly what gets signed and PUT)")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint whose answers are NOT verified against finalized headers (ADR-062 §4 Stage A; prints a warning on every run)")
	mailboxCA := flags.String("mailbox-ca", "", "with an https:// --mailbox: the PEM certificate of that mailbox (required there)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl put-envelope --wallet <seed-file> --chain <json-rpc> --mailbox <url> --lease-id <n> --envelope <file> [--mailbox-ca <file>]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	var missing []string
	if *walletPath == "" {
		missing = append(missing, "--wallet")
	}
	if *chainRPC == "" {
		missing = append(missing, "--chain")
	}
	if *mailboxURL == "" {
		missing = append(missing, "--mailbox")
	}
	if *leaseID == 0 {
		missing = append(missing, "--lease-id")
	}
	if *envelopePath == "" {
		missing = append(missing, "--envelope")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flags: %s", strings.Join(missing, ", "))
	}
	// An https mailbox is trusted only through its own --mailbox-ca, as the other commands that write to one are.
	mailboxClient, err := oneMailboxClient(*mailboxURL, *mailboxCA, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	envelope, err := os.ReadFile(*envelopePath)
	if err != nil {
		return fmt.Errorf("read the envelope file: %w", err)
	}
	if len(envelope) == 0 {
		return errors.New("the envelope file is empty")
	}

	chainEndpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(chainEndpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(chainEndpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	genesis, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr)
	if err != nil {
		return err
	}
	signature := client.SignEnvelope(genesis, *leaseID, envelope)
	statusCode, err := tenantclient.PutEnvelope(ctx, mailboxClient, *mailboxURL, *leaseID, envelope, signature)
	if err != nil {
		return fmt.Errorf("put the envelope: %w", err)
	}
	fmt.Printf("HTTP %d\n", statusCode)
	if statusCode < 200 || statusCode >= 300 {
		return fmt.Errorf("the mailbox refused the signed envelope (HTTP %d)", statusCode)
	}
	return nil
}

func splitLocators(raw string) []string {
	var locators []string
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			locators = append(locators, trimmed)
		}
	}
	return locators
}

var volumeSpec = regexp.MustCompile(`^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):(/[^:]+)$`)

// parseVolumeFlags reads --volume <volume-uuid>:<mount-path>.
func parseVolumeFlags(values []string) ([]*agentv1.VolumeAttachment, error) {
	var volumes []*agentv1.VolumeAttachment
	for _, value := range values {
		parts := volumeSpec.FindStringSubmatch(value)
		if parts == nil {
			return nil, fmt.Errorf("--volume %q: want <volume-uuid>:</mount/path>, the uuid in lower case", value)
		}
		volumes = append(volumes, &agentv1.VolumeAttachment{VolumeId: parts[1], MountPath: parts[2]})
	}
	return volumes, nil
}

// newWorkloadID mints a uuid-v4-shaped workload id (no uuid dependency:
// the id only needs to be unique per tenant workload and human-quotable).
func newWorkloadID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand does not fail in practice; a deterministic fallback
		// would collide -- panic loudly rather than mint a duplicate.
		panic(fmt.Sprintf("tenantctl: generate the workload id: %v", err))
	}
	raw[6] = (raw[6] & 0x0f) | 0x40 // version 4
	raw[8] = (raw[8] & 0x3f) | 0x80 // variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

// runtimeOf is the spec's runtime: VM for a VM workload, container otherwise.
func runtimeOf(vm *tenantclient.VMInputs) agentv1.Runtime {
	if vm != nil {
		return agentv1.Runtime_RUNTIME_VM
	}
	return agentv1.Runtime_RUNTIME_CONTAINER
}

// vmResources is VH51: a VM gets whole vCPUs (a multiple of 1000 millicores) and no GPU.
func vmResources(cpuMillicores uint64, gpus int) error {
	if gpus != 0 {
		return fmt.Errorf("a VM workload takes no GPU (--gpu-count must be 0 with --vm-image-url)")
	}
	if cpuMillicores != 0 && cpuMillicores%1000 != 0 {
		return fmt.Errorf("a VM workload takes whole vCPUs: --cpu-millicores must be a multiple of 1000, got %d", cpuMillicores)
	}
	return nil
}
