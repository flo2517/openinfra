package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

const logsGrantUsage = `usage: tenantctl logs-grant --wallet <seed> --key <the same seed> --observation-key <public key file> --chain <json-rpc> --lease <n> --mailboxes <urls> --log-day-bytes <n> --log-total-bytes <n> [--copy <file>] [--renew] [--streams stdout,stderr[,metrics]]
  --streams names the streams the grant covers. metrics is added only when the customer asks for the Agent's samples.
  A renewal repeats the --streams of the grant it replaces: a renewal without it covers stdout and stderr only.
  Issues the write grant for a lease's logs. It names two or three storage nodes run by different operators,
  saves its copy to --copy before anything is sent, and PUTs it to every mailbox.
  --log-day-bytes and --log-total-bytes are required and above zero. When a limit is reached, writing stops; the workload goes on.
  --renew signs a new grant when the copy holds one that is still valid.
  The grant key is the one from "tenantctl object grant-key --key <key>".
  --observation-key is your observation public key file: the logs are sealed to it, and only its keystore reads them.
  Create it once with "tenantctl keystore observation --out <keystore>", which writes <keystore>.pub: give that .pub file.`

// logsGrantOptions are the inputs of one grant, from `logs-grant` or from `submit --logs`.
type logsGrantOptions struct {
	wallet, key, chain, mailboxes, copyPath string
	lease, dayBytes, totalBytes             uint64
	renew, trustRPC, allowHTTP              bool
	mailboxCA                               string
	// observationKey is the file with the tenant's observation public key.
	observationKey string
	// streams is the mask the grant covers. Metrics are in it only when the customer asks for them.
	streams uint8
}

// logsGrantLimits requires both byte limits above zero: a grant is never unlimited.
func logsGrantLimits(day, total uint64) error {
	if day == 0 || total == 0 {
		return errors.New("--log-day-bytes and --log-total-bytes are required and above zero: a grant is never unlimited, and writing stops when a limit is reached")
	}
	return nil
}

// copyToResend decides what the copy means for this run. A grant the copy holds that is still valid is sent again as
// the bytes it was sent as, unless --renew asks for a new grant; a renewal goes past the not_after it replaces.
// It returns the copy to resend (nil when a new grant is signed) and the not_after of the copy.
func copyToResend(copyPath string, finalized uint64, renew bool) (*logGrantCopy, uint64, error) {
	prev, found, err := readGrantCopy(copyPath)
	if err != nil {
		return nil, 0, err
	}
	if !found {
		return nil, 0, nil
	}
	if renew || prev.Expiry <= finalized {
		return nil, prev.NotAfter, nil
	}
	if prev.Frame == "" {
		return nil, 0, fmt.Errorf("%s holds a grant valid until block %d but no sent frame: pass --renew to sign a new one", copyPath, prev.Expiry)
	}
	return &prev, prev.NotAfter, nil
}

func readGrantCopy(path string) (logGrantCopy, bool, error) {
	var cp logGrantCopy
	blob, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cp, false, nil
	}
	if err != nil {
		return cp, false, fmt.Errorf("read the grant copy %s: %w", path, err)
	}
	if err := json.Unmarshal(blob, &cp); err != nil {
		return cp, false, fmt.Errorf("the grant copy %s is not valid: %w", path, err)
	}
	return cp, true, nil
}

// runLogsGrant is `tenantctl logs-grant`: the grant for a lease's logs, issued after the lease exists.
func runLogsGrant(args []string, stdout, stderr io.Writer) error {
	var o logsGrantOptions
	flags := flag.NewFlagSet("tenantctl logs-grant", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&o.wallet, "wallet", "", "the tenant's 32-byte Ed25519 seed file (the lease's consumer, the signer)")
	flags.StringVar(&o.key, "key", "", "the wallet's own seed file, which signs the log grant (its grant key comes from `tenantctl object grant-key`)")
	flags.StringVar(&o.observationKey, "observation-key", "", "your observation public key file, which the logs are sealed to; "+observationKeyHelp)
	flags.StringVar(&o.chain, "chain", "", "the chain's JSON-RPC endpoint")
	flags.BoolVar(&o.trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning)")
	flags.Uint64Var(&o.lease, "lease", 0, "the lease id")
	flags.StringVar(&o.mailboxes, "mailboxes", "", "mailbox base URLs to PUT the grant to, comma-separated")
	flags.StringVar(&o.mailboxCA, "mailbox-ca", "", "with https:// mailboxes: the PEM certificate of each mailbox, one file or one per mailbox in order")
	flags.BoolVar(&o.allowHTTP, "allow-http-mailboxes", false, "development only: accept plain http mailboxes (off by default)")
	flags.Uint64Var(&o.dayBytes, "log-day-bytes", 0, "the most bytes the logs may write per day (required, above zero)")
	flags.Uint64Var(&o.totalBytes, "log-total-bytes", 0, "the most bytes the logs may write in total (required, above zero)")
	flags.StringVar(&o.copyPath, "copy", "", "where the grant copy is saved (default logs-grant-<lease>.json)")
	flags.BoolVar(&o.renew, "renew", false, "sign a new grant even though the copy holds one still valid")
	streamsValue := flags.String("streams", "stdout,stderr", "the streams the grant covers: stdout, stderr and/or metrics (metrics only when asked for)")
	genesis := genesisFlags(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	streams, err := parseStreams(*streamsValue)
	if err != nil {
		return err
	}
	o.streams = streams
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	required := map[string]string{"wallet": o.wallet, "key": o.key, "observation-key": o.observationKey, "chain": o.chain, "mailboxes": o.mailboxes}
	for name, value := range required {
		if value == "" {
			fmt.Fprintln(stderr, logsGrantUsage)
			if name == "observation-key" {
				return fmt.Errorf("missing required flag: --observation-key (your observation public key file); %s", observationKeyHelp)
			}
			return fmt.Errorf("missing required flag: --%s", name)
		}
	}
	if o.lease == 0 {
		fmt.Fprintln(stderr, logsGrantUsage)
		return errors.New("missing required flag: --lease")
	}
	if err := logsGrantLimits(o.dayBytes, o.totalBytes); err != nil {
		return err
	}
	if o.copyPath == "" {
		o.copyPath = "logs-grant-" + strconv.FormatUint(o.lease, 10) + ".json"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return issueLeaseLogGrant(ctx, o, *genesis, stdout, stderr)
}

// sentUnder reports whether key signed the frame a copy holds. A frame of a replaced key is refused by the
// mailbox and the Agent, so it is never sent again.
func sentUnder(c logGrantCopy, genesis [32]byte, lease uint64, key [32]byte) bool {
	frame, err := hex.DecodeString(c.Frame)
	if err != nil {
		return false
	}
	signature, err := hex.DecodeString(c.FrameSignature)
	return err == nil && envelopesig.LogGrant.VerifyPut(genesis, lease, frame, key, signature)
}

// issueLeaseLogGrant reads the lease and the directory, refuses an ended lease, another account's lease, or
// a copy that holds a valid grant, then issues the grant. It is the one function both commands call.
func issueLeaseLogGrant(ctx context.Context, o logsGrantOptions, pin genesisOptions, stdout, stderr io.Writer) error {
	endpoints, err := tenantclient.ParseEndpoints(o.chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, o.trustRPC, stderr); err != nil {
		return err
	}
	seed, err := loadWalletSeed(o.wallet)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	observation, err := loadObservationPublicKey(o.observationKey)
	if err != nil {
		return err
	}
	consumerKey := ed25519.NewKeyFromSeed(seed)
	var consumer [32]byte
	copy(consumer[:], consumerKey.Public().(ed25519.PublicKey))

	storageSeed, err := loadWalletSeed(o.key)
	if err != nil {
		return err
	}
	storageKey := ed25519.NewKeyFromSeed(storageSeed)
	zeroBytes(storageSeed)
	if err := checkLogKeyIsTheWallet(storageKey.Public().(ed25519.PublicKey), consumerKey.Public().(ed25519.PublicKey)); err != nil {
		return fmt.Errorf("--key: %w", err)
	}
	mldsaSeed, err := compositesig.ReadSeedFile(grantSeedPath(o.key))
	if err != nil {
		return fmt.Errorf("%s: run `tenantctl object grant-key --key %s` first: %w", grantSeedPath(o.key), o.key, err)
	}
	grantKey, err := tenantobjects.NewGrantKey(storageKey, mldsaSeed)
	zeroBytes(mldsaSeed)
	if err != nil {
		return err
	}
	defer grantKey.Wipe()

	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	client, err := tenantclient.NewClient(endpoints[0], seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	genesis, err := resolveSigningGenesis(ctx, client, o.wallet, pin, stderr)
	if err != nil {
		return err
	}

	lease, err := tenantobjects.Registry{RPC: rpc}.Lease(ctx, o.lease)
	if err != nil {
		return err
	}
	// The lease belongs to an account. The wallet must be that account's key in force at the finalized
	// head, which after a rotation is not the account itself (ADR-045 Amendment 12).
	reader, err := blockchainbridge.NewReadOnlyRegistrar(rpc)
	if err != nil {
		return err
	}
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return fmt.Errorf("read the finalized head: %w", err)
	}
	inForce, err := reader.PresentKeyAt(ctx, head, lease.Consumer)
	if err != nil {
		return fmt.Errorf("read the key in force for lease %d's account: %w", o.lease, err)
	}
	if inForce != consumer {
		return fmt.Errorf("lease %d belongs to account %x, and --wallet is not its key in force: no grant made", o.lease, lease.Consumer)
	}
	finalized, err := queueregistry.NewChainReader(queueregistry.NewHTTPRPC(endpoints[0]), "").FinalizedHeight()
	if err != nil {
		return fmt.Errorf("read the finalized height: %w", err)
	}
	if expiry := tenantobjects.ExpiryForLeaseEnd(lease.End); finalized >= expiry {
		return fmt.Errorf("lease %d has ended (its grant would expire at block %d, the chain is at %d): no grant made", o.lease, expiry, finalized)
	}
	var blocksLeft uint64
	if lease.End > finalized {
		blocksLeft = lease.End - finalized
	}
	if err := checkMetricsRoom(o.streams, o.dayBytes, o.totalBytes, blocksLeft, stderr); err != nil {
		return err
	}
	resend, prevNotAfter, err := copyToResend(o.copyPath, finalized, o.renew)
	if err != nil {
		return err
	}
	if resend != nil && !sentUnder(*resend, genesis, o.lease, consumer) {
		fmt.Fprintf(stderr, "note: the grant in %s was signed with a key that is no longer in force: a new one is signed\n", o.copyPath)
		resend = nil
	}
	if err := checkCopyStreams(o.copyPath, resend != nil, grantStreams(o.streams), stderr); err != nil {
		return err
	}
	if err := checkCopyObservation(o.copyPath, resend != nil, observation, stderr); err != nil {
		return err
	}

	directory, err := directoryFor(ctx, rpc, objectFlags{mailboxes: o.mailboxes, mailboxCA: o.mailboxCA, allowHTTP: o.allowHTTP}, pin)
	if err != nil {
		return err
	}
	listing, err := directory.List(ctx)
	if err != nil {
		return fmt.Errorf("read the storage nodes: %w", err)
	}
	for _, problem := range listing.Problems {
		fmt.Fprintf(stderr, "note: %s\n", problem)
	}
	encryptionKey, found, err := client.EncryptionKey(ctx, lease.Provider)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: provider %x (lease %d)", tenantclient.ErrNoEncryptionKey, lease.Provider, o.lease)
	}
	recipient, err := hybridkem.NewPublicKey(encryptionKey)
	if err != nil {
		return fmt.Errorf("the provider's published encryption key is malformed: %w", err)
	}

	clients, err := mailboxClients(o.mailboxes, o.mailboxCA)
	if err != nil {
		return err
	}
	err = issueLogGrant(ctx, logGrantPlan{
		Resend:       resend,
		PrevNotAfter: prevNotAfter,
		Genesis:      genesis,
		Lease:        o.lease,
		Provider:     lease.Provider,
		LeaseEnd:     lease.End,
		Finalized:    finalized,
		Now:          time.Now(),
		Records:      listing.Records,
		Want:         maxLogNodes,
		DayBytes:     o.dayBytes,
		TotalBytes:   o.totalBytes,
		Streams:      o.streams,
		Key:          grantKey,
		Consumer:     consumerKey,
		Account:      lease.Consumer,
		Recipient:    recipient,
		Observation:  observation,
		Mailboxes:    splitLocators(o.mailboxes),
		CopyPath:     o.copyPath,
		RecordPath:   leaseRecordPath(o.wallet, o.lease, genesis),
		Clients:      clients,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "log grant issued for lease %d: copy %s, valid until block %d, %d mailbox(es)\n",
		o.lease, o.copyPath, tenantobjects.ExpiryForLeaseEnd(lease.End), len(splitLocators(o.mailboxes)))
	return nil
}

// logsGrantRetry is what the printed logs-grant command repeats from the submit.
type logsGrantRetry struct {
	// streams is the --streams value the grant was issued with, empty for the default stdout,stderr.
	streams                  string
	logKey, chain, mailboxes string
	dayBytes, totalBytes     uint64
	allowHTTP, trustRPC      bool
	mailboxCA, genesis       string
	// copyPath is the grant copy the command reads and writes: the retry keeps the same --copy.
	copyPath string
	// observationKey is the file with the observation public key.
	observationKey string
}

// metricsBytesPerDay is what a metrics stream writes in a day on each node: once a minute, a sealed batch (about
// 4.7 kB, most of it keys and signature) and a signed head (about 3.6 kB), rounded up.
const metricsBytesPerDay = 13_000_000

// checkMetricsRoom says at the flag what metrics cost: their objects count in the same day and total byte limits as
// the logs. Limits that metrics alone would use up over the blocks left are refused: once a limit is reached, the
// logs stop too, and a quiet workload's customer would find out by missing them.
func checkMetricsRoom(mask uint8, dayBytes, totalBytes, blocks uint64, w io.Writer) error {
	if mask&tenantobjects.WriteStreamMetrics == 0 {
		return nil
	}
	days := float64(blocks) * logGrantBlockSeconds / (24 * 60 * 60)
	need := metricsBytesPerDay * days
	if dayBytes <= metricsBytesPerDay || float64(totalBytes) <= need {
		return fmt.Errorf("metrics write about %d MB a day, %.0f MB until the lease ends, inside the same limits as the logs: --log-day-bytes and --log-total-bytes must be above that, or leave metrics out",
			metricsBytesPerDay/1_000_000, need/1_000_000)
	}
	fmt.Fprintf(w, "note: metrics share the day and total byte limits with the logs: they use about %d MB a day, %.0f MB until the lease ends\n",
		metricsBytesPerDay/1_000_000, need/1_000_000)
	return nil
}

// streamNames is the --streams value of a mask.
func streamNames(mask uint8) string {
	var names []string
	for _, s := range []struct {
		bit  uint8
		name string
	}{
		{tenantobjects.WriteStreamStdout, "stdout"},
		{tenantobjects.WriteStreamStderr, "stderr"},
		{tenantobjects.WriteStreamMetrics, "metrics"},
	} {
		if mask&s.bit != 0 {
			names = append(names, s.name)
		}
	}
	return strings.Join(names, ",")
}

// retryStreams is the --streams value a retry command must repeat: empty when it is the default.
func retryStreams(mask uint8) string {
	if mask == grantStreams(0) {
		return ""
	}
	return streamNames(mask)
}

// checkCopyStreams compares the streams asked for with those of the grant the copy holds. A grant sent again covers
// what it was signed for, so other streams need --renew; a renewal that changes them says so.
func checkCopyStreams(copyPath string, resend bool, asked uint8, w io.Writer) error {
	prev, found, err := readGrantCopy(copyPath)
	if err != nil || !found {
		return err
	}
	body, err := hex.DecodeString(prev.Body)
	if err != nil {
		return fmt.Errorf("the grant copy %s is not valid: %w", copyPath, err)
	}
	held, err := tenantobjects.WriteBodyStreams(body)
	if err != nil {
		return fmt.Errorf("the grant copy %s is not valid: %w", copyPath, err)
	}
	if held == asked {
		return nil
	}
	if resend {
		return fmt.Errorf("%s holds a valid grant for %s, not for %s: pass --renew to sign a new one", copyPath, streamNames(held), streamNames(asked))
	}
	fmt.Fprintf(w, "note: the grant in %s covers %s; the new one covers %s\n", copyPath, streamNames(held), streamNames(asked))
	return nil
}

// checkCopyObservation compares the observation key asked for with the one the copy's grant was made with. A grant sent
// again keeps its own key, so another key needs --renew. A copy that names no key was made before grants carried one.
func checkCopyObservation(copyPath string, resend bool, asked *hybridkem.PublicKey, w io.Writer) error {
	prev, found, err := readGrantCopy(copyPath)
	if err != nil || !found || prev.Observation == hex.EncodeToString(asked.Bytes()) {
		return err
	}
	if resend {
		return fmt.Errorf("the grant in %s was made with another observation key, or with none: pass --renew to sign a new one", copyPath)
	}
	if prev.Observation != "" {
		fmt.Fprintf(w, "note: the grant in %s used another observation key; what was written under it opens only with that key's keystore, so keep it\n", copyPath)
	}
	return nil
}

// logsGrantRetryCommand is the command that issues the grant again after a failed PUT. It carries --renew: the copy
// the failed grant left on disk holds a grant that is still valid, and without --renew logs-grant refuses to sign
// another one, so the printed command would never work.
func logsGrantRetryCommand(lease uint64, r logsGrantRetry) string {
	cmd := fmt.Sprintf("tenantctl logs-grant --lease %d --wallet <seed-file> --key %s --observation-key %s --chain %s --mailboxes %s --log-day-bytes %d --log-total-bytes %d --renew",
		lease, r.logKey, r.observationKey, r.chain, r.mailboxes, r.dayBytes, r.totalBytes)
	if r.copyPath != "" {
		cmd += " --copy " + r.copyPath
	}
	if r.streams != "" {
		cmd += " --streams " + r.streams
	}
	if r.allowHTTP {
		cmd += " --allow-http-mailboxes"
	}
	if r.trustRPC {
		cmd += " --trust-rpc"
	}
	if r.mailboxCA != "" {
		cmd += " --mailbox-ca " + r.mailboxCA
	}
	if r.genesis != "" {
		cmd += " --genesis " + r.genesis
	}
	return cmd
}
