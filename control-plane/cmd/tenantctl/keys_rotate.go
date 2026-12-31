package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

// `tenantctl keys rotate` moves the customer's account to a new key (ADR-049 Amendment 6). It sends the call the
// provider's rotate-key sends, and changes nothing else on the chain. The new key goes to an encrypted keystore that is
// read back before the call is sent. The old keystore is never deleted. Rerunning finishes an unfinished rotation or
// says it is done.

// The rotation's amounts, as the runtime has them: blockchain/runtime RotationFee and RotationFloat. The burn is provisional
// until the owner confirms it (ADR-049 Amendment 6).
const (
	rotationBurn  = 10
	rotationFloat = 250
)

// rotationDeadlineSeconds is how long a submitted rotation can land: the runtime's deadline is 200 blocks, about ten
// minutes at a three-second slot. After it the signed call is refused, so a rerun may submit a new one.
const rotationDeadlineSeconds = 15 * 60

// rotationMarker records a submitted rotation next to the new keystore, so a rerun waits for it instead of paying twice.
type rotationMarker struct {
	NewAccount  string `json:"new_account"`
	Identity    string `json:"identity,omitempty"` // the account the new key acts for, written by the rotation that made it
	SubmittedAt int64  `json:"submitted_at"`
}

// accountOf is the account a wallet key acts for. A key made by an earlier rotation carries its account in its record,
// which stays right after the key is retired; otherwise the chain says it, and a key that was never rotated in is its own.
func accountOf(walletKey [32]byte, record *rotationMarker, chainIdentity [32]byte, chainFound bool) ([32]byte, error) {
	if record != nil && record.Identity != "" {
		raw, err := hex.DecodeString(record.Identity)
		if err != nil || len(raw) != 32 {
			return [32]byte{}, errors.New("the record of this key names no valid account; not rotating")
		}
		var account [32]byte
		copy(account[:], raw)
		return account, nil
	}
	if chainFound {
		return chainIdentity, nil
	}
	return walletKey, nil
}

// refuseSameKey stops a rotation to the key it is made from: the chain would refuse it, and the fee would be lost.
func refuseSameKey(current, next [32]byte) error {
	if current == next {
		return errors.New("the new key is the same as the current one; nothing was sent")
	}
	return nil
}

// rotationAction is what a run does, decided from the finalized chain and the marker.
type rotationAction int

const (
	actionDone   rotationAction = iota // the key in force is not the wallet key: nothing to do
	actionRotate                       // the wallet key is in force and nothing is pending
	actionWait                         // a submitted rotation has not finalized yet and can still land
)

// decideRotation returns the action for a wallet key, the key in force for its account, and a pending marker.
func decideRotation(walletKey, inForce [32]byte, marker *rotationMarker, now time.Time) rotationAction {
	if inForce != walletKey {
		return actionDone
	}
	if marker != nil && now.Unix()-marker.SubmittedAt < rotationDeadlineSeconds {
		return actionWait
	}
	return actionRotate
}

// rotationCostText is the cost shown before the confirmation: the burn and the float come from the identity's balance.
func rotationCostText(balance uint64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "free balance now: %d\n", balance)
	fmt.Fprintf(&b, "the rotation burns %d from it, and moves up to %d to the new key for its fees (what is there, if less).\n",
		rotationBurn, rotationFloat)
	b.WriteString("the old key's balance returns to the account, except at the first rotation.\n")
	b.WriteString("the burn is provisional until the owner confirms it (ADR-049 Amendment 6).\n")
	return b.String()
}

// verifyNewKeystore reads the keystore back and checks it holds the seed that was written.
func verifyNewKeystore(path string, want []byte, open func(string) ([]byte, error)) error {
	got, err := open(path)
	if err != nil {
		return fmt.Errorf("read the new keystore back: %w", err)
	}
	defer zeroBytes(got)
	if !bytes.Equal(got, want) {
		return errors.New("the new keystore does not read back as the key that was written; nothing was sent")
	}
	return nil
}

func runKeys(args []string) error {
	if len(args) == 0 || args[0] != "rotate" {
		return errors.New("usage: tenantctl keys rotate --wallet <current keystore> --new-keystore <new file> --chain <rpc url> [--yes]")
	}
	return runKeysRotate(args[1:], stdinReader, os.Stdout)
}

// rotationChain is what a rotation reads from the chain and sends to it. The live one is the chain; the tests use a fake
// that keeps the same rules.
type rotationChain interface {
	Genesis(ctx context.Context) ([32]byte, error)
	// IdentityOf is the account a key was rotated in for, and whether it was.
	IdentityOf(ctx context.Context, key [32]byte) ([32]byte, bool, error)
	// PresentKey is the key in force for an account.
	PresentKey(ctx context.Context, account [32]byte) ([32]byte, error)
	FreeBalance(ctx context.Context, account [32]byte) (uint64, error)
	// Rotate sends the rotation signed by the key in oldSeed, to the key in newSeed, and returns once it is finalized.
	// It signs for the chain of this genesis only.
	Rotate(ctx context.Context, genesis [32]byte, oldSeed, newSeed []byte) error
}

// liveRotationChain is the rotation's chain: the finalized head for reads, and the same call the provider's rotate-key sends.
type liveRotationChain struct {
	rpc *blockchainbridge.RPCClient
	reg *blockchainbridge.Registrar
}

func (c liveRotationChain) Genesis(ctx context.Context) ([32]byte, error) {
	return c.rpc.GenesisHash(ctx)
}

func (c liveRotationChain) IdentityOf(ctx context.Context, key [32]byte) ([32]byte, bool, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return [32]byte{}, false, err
	}
	return c.reg.IdentityOfKeyAt(ctx, head, key)
}

func (c liveRotationChain) PresentKey(ctx context.Context, account [32]byte) ([32]byte, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	return c.reg.PresentKeyAt(ctx, head, account)
}

func (c liveRotationChain) FreeBalance(ctx context.Context, account [32]byte) (uint64, error) {
	return blockchainbridge.FinalizedFreeBalance(ctx, c.rpc, account)
}

func (c liveRotationChain) Rotate(ctx context.Context, genesis [32]byte, oldSeed, newSeed []byte) error {
	signer, err := blockchainbridge.NewRegistrarFromSeed(c.rpc, oldSeed)
	if err != nil {
		return err
	}
	// The registrar asks the node for its genesis again: what is signed is for the chain that was checked, or not at all.
	signer.ExpectGenesis(genesis)
	// A key made by an earlier rotation acts for its account through act_as; without this the call is signed for the key.
	if err := signer.ResolveIdentity(ctx); err != nil {
		return fmt.Errorf("read which account this key acts for; not rotating: %w", err)
	}
	next, err := blockchainbridge.NewRegistrarFromSeed(c.rpc, newSeed)
	if err != nil {
		return err
	}
	return signer.RotateKey(ctx, next)
}

// keysRotateOptions are the command's inputs.
type keysRotateOptions struct {
	walletPath string
	newPath    string
	yes        bool
	// abandonPending lifts the refusal for a pending queue send and for an unreadable queue state file. It changes
	// no file: the pending entry stays as it is, and nothing is sent under its sequence again (QG237).
	abandonPending bool
	genesis        *genesisOptions
}

func runKeysRotate(args []string, in *bufio.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("tenantctl keys rotate", flag.ContinueOnError)
	walletPath := flags.String("wallet", "", "the current keystore (or legacy seed file)")
	newPath := flags.String("new-keystore", "", "where the new keystore goes; an existing file is read back and used")
	chain := flags.String("chain", "", "the chain's JSON-RPC URL")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	yes := flags.Bool("yes", false, "confirm the cost without a prompt")
	abandonPending := flags.Bool("abandon-pending", false, "rotate while a queue send is pending, or while a queue state file cannot be read: nothing is changed or sent for them (use after a theft)")
	genesisOpts := genesisFlags(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *newPath == "" || *chain == "" {
		return errors.New("missing required flag: --wallet, --new-keystore and --chain are needed")
	}
	if err := checkChainFlag(*chain, *trustRPC); err != nil {
		return err
	}
	rpc, err := blockchainbridge.NewRPCClient(*chain, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	reg, err := blockchainbridge.NewReadOnlyRegistrar(rpc)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	return rotateWith(ctx, liveRotationChain{rpc: rpc, reg: reg}, keysRotateOptions{
		abandonPending: *abandonPending,
		walletPath:     *walletPath, newPath: *newPath, yes: *yes, genesis: genesisOpts,
	}, in, out)
}

// rotateWith runs the rotation against a chain. It decides from the chain and the records what to do, and sends at most
// one rotation.
func rotateWith(ctx context.Context, chain rotationChain, opts keysRotateOptions, in *bufio.Reader, out io.Writer) error {
	oldSeed, err := loadWalletSeed(opts.walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(oldSeed)
	walletKey, err := tenantclient.AccountFromSeed(oldSeed)
	if err != nil {
		return err
	}
	// The wallet signs for one chain only: its genesis must match the pin, as every signing command checks.
	genesis, err := chain.Genesis(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	if explicit, err := opts.genesis.explicitGenesis(); err != nil {
		return err
	} else if explicit != nil && *explicit != genesis {
		return fmt.Errorf("the node reports genesis %x, but the command names %x: refusing to sign", genesis, *explicit)
	}
	if err := checkStoredGenesis(opts.walletPath, genesis, opts.genesis.Accept); err != nil {
		return err
	}

	// The account is the one this key acts for; the key in force is what the chain accepts for it now.
	walletRecord, err := readRotationMarker(opts.walletPath)
	if err != nil {
		return err
	}
	chainIdentity, found, err := chain.IdentityOf(ctx, walletKey)
	if err != nil {
		return fmt.Errorf("the chain cannot say which account this key signs for; not rotating: %w", err)
	}
	account, err := accountOf(walletKey, walletRecord, chainIdentity, found)
	if err != nil {
		return err
	}
	inForce, err := chain.PresentKey(ctx, account)
	if err != nil {
		return fmt.Errorf("the key in force cannot be read; not rotating: %w", err)
	}
	marker, err := readRotationMarker(opts.newPath)
	if err != nil {
		return err
	}
	switch decideRotation(walletKey, inForce, marker, time.Now()) {
	case actionDone:
		fmt.Fprintf(out, "already replaced: this key no longer acts for account %x. The key in force is %x; use the keystore that holds it. Nothing was sent.\n",
			account, inForce)
		// A rerun finishes an interrupted move, but only when the keystore given is the one in force (QG231).
		if marker != nil && marker.NewAccount == hex.EncodeToString(inForce[:]) {
			if err := moveReaderRecords(out, opts.walletPath, opts.newPath); err != nil {
				return err
			}
		}
		return nil
	case actionWait:
		fmt.Fprintf(out, "a rotation to %s was started at %s and has not finalized. It may or may not have been sent, so it is not sent again before %s; run this command again after that.\n",
			marker.NewAccount, time.Unix(marker.SubmittedAt, 0).UTC().Format(time.RFC3339),
			time.Unix(marker.SubmittedAt+rotationDeadlineSeconds, 0).UTC().Format(time.RFC3339))
		return nil
	}

	balance, err := chain.FreeBalance(ctx, account)
	if err != nil {
		return fmt.Errorf("read the free balance: %w", err)
	}
	// A pending queue send is signed by the key being replaced. Rotating under it would leave a send the new key
	// cannot finish, so the rotation waits for it to be stored, unless the owner says otherwise.
	// A pending queue send is signed by the key being replaced. Nothing is changed for it here: the refusal says how
	// to proceed, and --abandon-pending only lifts the refusal (QG237). The state files are not written by this step.
	pending, corrupt, err := pendingQueueSends(opts.walletPath)
	if err != nil {
		return err
	}
	if len(corrupt) > 0 && !opts.abandonPending {
		return fmt.Errorf("a queue state file cannot be read (%s): not rotating. Set the damaged file aside (move it, do not delete it), or pass --abandon-pending to rotate anyway",
			strings.Join(corrupt, ", "))
	}
	if len(corrupt) > 0 {
		fmt.Fprintf(out, "skipped %d unreadable queue state file(s) because --abandon-pending was given: %s\n", len(corrupt), strings.Join(corrupt, ", "))
	}
	if len(pending) > 0 && !opts.abandonPending {
		return fmt.Errorf("a queue send is pending for %s (sequence %s): not rotating. Run `tenantctl queue recover` or `tenantctl queue send` for that queue until it is stored, then rotate. If the key is stolen and time matters, pass --abandon-pending: the pending entry is not changed and is not sent again by this command",
			strings.Join(pending.queues(), ", "), pending.sequences())
	}
	queues, err := queueStates(opts.walletPath)
	if err != nil {
		return err
	}
	if len(queues) > 0 {
		fmt.Fprintf(out, "this key sends to %d queue(s): %s. After the rotation this key cannot send to them; the new key cannot send to them either until the queue's policy lists it (a new policy version, not built yet).\n",
			len(queues), strings.Join(queues, ", "))
	}
	// A reader keeps its own record per queue. Once the rotation is final, each record moves to the new keystore's
	// name, so the new key continues the read (QG231). A reader that is running must be stopped first.
	readers, err := queueFiles(opts.walletPath, ".consumer")
	if err != nil {
		return err
	}
	if len(readers) > 0 {
		fmt.Fprintf(out, "this key reads %d queue(s): %s. After the rotation is final, each read record moves to the new keystore's name. Stop any reader that runs with this key before rotating: a running reader would write to the record that is moved.\n",
			len(readers), strings.Join(readers, ", "))
	}
	fmt.Fprintln(out, "finish any interrupted command first: rerunning it after the rotation would pay twice.")
	if len(pending) > 0 && opts.abandonPending {
		fmt.Fprintf(out, "a pending queue send (sequence %s) is left as it is; it was not sent again, and it will not be sent by this command.\n", pending.sequences())
	}
	// The public address name is computed from the key, so the rotation changes it. Addresses published
	// before the rotation carry the old name.
	fmt.Fprintln(out, "the public address name is computed from your key: the rotation changes it. Addresses you published before the rotation carry the old name.")
	fmt.Fprintln(out, "for 24 hours after the rotation, or 28,800 finalized blocks if that comes first, what the old key signed keeps working: its addresses, its storage layers and its log grants. Then it stops. Sign them again with the new key before then: the addresses (own domain names: tenantctl own-domain resign), the layers of each lease (tenantctl images publish-part), and the log grant of each lease (tenantctl logs-grant).")
	fmt.Fprintln(out, "an order not yet deployed that carries a composite tenant key is refused after the rotation, with its own reason. Cancel it to get the money back.")
	fmt.Fprint(out, rotationCostText(balance))
	if !opts.yes && !confirm(in, out) {
		fmt.Fprintln(out, "not rotated.")
		return nil
	}

	// The new key is written and read back before any call is sent. An existing file is used as it is.
	newSeed, err := newOrExistingKeystore(opts.newPath, genesis, out)
	if err != nil {
		return err
	}
	defer zeroBytes(newSeed)
	newAccount, err := tenantclient.AccountFromSeed(newSeed)
	if err != nil {
		return err
	}
	if err := refuseSameKey(walletKey, newAccount); err != nil {
		return err
	}
	if err := checkReaderRecordTargets(opts.walletPath, opts.newPath); err != nil {
		return err
	}
	record := rotationMarker{NewAccount: hex.EncodeToString(newAccount[:]), Identity: hex.EncodeToString(account[:]), SubmittedAt: time.Now().Unix()}
	if err := writeRotationMarker(opts.newPath, record); err != nil {
		return err
	}
	if err := chain.Rotate(ctx, genesis, oldSeed, newSeed); err != nil {
		return fmt.Errorf("the rotation was not finalized: %w (run this command again; the new keystore stays)", err)
	}
	fmt.Fprintf(out, "rotated: the account %x now acts with the new key %x, finalized.\n", account, newAccount)
	fmt.Fprintln(out, "the old key stops working for good: a call signed with it is refused from now on, including calls from scripts.")
	fmt.Fprintf(out, "places that may still hold the old key: the Agent's key file and its settings, scripts and CI secrets, the Terraform provider's wallet setting, and any plain copy of the old keystore. Point them at %s.\n", opts.newPath)
	fmt.Fprintln(out, "the old keystore is kept, not deleted.")
	fmt.Fprintln(out, "a rotation replaces the signing key only. The message key file of a reader is not replaced: if it sat on the same machine as a stolen wallet, it is stolen too.")
	if err := moveReaderRecords(out, opts.walletPath, opts.newPath); err != nil {
		return err
	}
	fmt.Fprintln(out, "read records on OTHER machines are not moved by this command: on each machine that reads a queue with the old keystore, with its reader stopped, copy <old wallet>.queue-<id>.consumer to <new wallet>.queue-<id>.consumer by hand.")
	fmt.Fprintln(out, "if you hold own domain names, sign them again with the new key: tenantctl own-domain resign. Without it they close after 24 hours (ADR-082).")
	return nil
}

// confirm asks for "yes" on the shared stdin reader, and refuses when there is none. The shared reader matters: the
// passphrase prompts read piped lines through it too, and a second reader would lose what the first had buffered.
func confirm(in *bufio.Reader, out io.Writer) bool {
	fmt.Fprint(out, "type yes to rotate: ")
	line, err := readLine(in)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(line)) == "yes"
}

// newOrExistingKeystore returns the seed of the keystore at path, creating and reading it back when it does not exist.
func newOrExistingKeystore(path string, genesis [32]byte, out io.Writer) ([]byte, error) {
	if _, err := os.Lstat(path); err == nil {
		seed, err := loadWalletSeed(path)
		if err != nil {
			return nil, fmt.Errorf("the new keystore %s exists and does not open: %w", path, err)
		}
		if err := checkStoredGenesis(path, genesis, false); err != nil {
			zeroBytes(seed)
			return nil, err
		}
		fmt.Fprintf(out, "using the existing new keystore %s\n", path)
		return seed, nil
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("random seed: %w", err)
	}
	if err := sealAndWrite(seed, path, false); err != nil {
		zeroBytes(seed)
		return nil, err
	}
	if err := verifyNewKeystore(path, seed, loadWalletSeed); err != nil {
		zeroBytes(seed)
		return nil, err
	}
	// The new keystore is pinned to this chain's genesis, as every wallet is, before it is used.
	if err := checkStoredGenesis(path, genesis, false); err != nil {
		zeroBytes(seed)
		return nil, err
	}
	return seed, nil
}

func rotationMarkerPath(newPath string) string { return newPath + ".rotation.json" }

func readRotationMarker(newPath string) (*rotationMarker, error) {
	raw, err := os.ReadFile(rotationMarkerPath(newPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m rotationMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("the rotation record %s is not readable: %w", rotationMarkerPath(newPath), err)
	}
	return &m, nil
}

// writeRotationMarker replaces the marker as a whole: the new file is synced
// before the rename, so a crash leaves the old marker or the new one, never a
// truncated record that would block reruns.
func writeRotationMarker(newPath string, m rotationMarker) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFileDurable(rotationMarkerPath(newPath), raw)
}

// pendingQueue names one queue whose send is pending in the wallet's state.
type pendingQueue struct {
	queue    string
	sequence uint64
}

type pendingSends []pendingQueue

func (p pendingSends) queues() []string {
	out := make([]string, 0, len(p))
	for _, s := range p {
		out = append(out, s.queue)
	}
	return out
}

func (p pendingSends) sequences() string {
	parts := make([]string, 0, len(p))
	for _, s := range p {
		parts = append(parts, fmt.Sprint(s.sequence))
	}
	return strings.Join(parts, ", ")
}

// pendingQueueSends lists the queues whose send state holds a pending entry, and the state files it cannot read.
// The state files are the wallet's own: <wallet>.queue-<id>.state, the name a send looks for.
func pendingQueueSends(walletPath string) (pendingSends, []string, error) {
	dir := filepath.Dir(walletPath)
	base := filepath.Base(walletPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var out pendingSends
	var corrupt []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, base+".queue-") || !strings.HasSuffix(name, ".state") {
			continue
		}
		st, err := loadProducerState(filepath.Join(dir, name))
		if err != nil {
			corrupt = append(corrupt, name)
			continue
		}
		if st.Pending != nil {
			out = append(out, pendingQueue{queue: strings.TrimSuffix(strings.TrimPrefix(name, base+".queue-"), ".state"), sequence: st.Pending.Sequence})
		}
	}
	return out, corrupt, nil
}

// readerRecordName is the record a reader keeps for one queue beside a wallet.
func readerRecordName(wallet, queue string) string {
	return wallet + ".queue-" + queue + ".consumer"
}

// checkReaderRecordTargets refuses before the rotation when a reader record already sits at the new keystore's name
// with other bytes: the move would have to choose one of them, so it does not (QG231).
func checkReaderRecordTargets(oldPath, newPath string) error {
	queues, err := queueFiles(oldPath, ".consumer")
	if err != nil {
		return err
	}
	for _, q := range queues {
		from, to := readerRecordName(oldPath, q), readerRecordName(newPath, q)
		a, errA := os.ReadFile(from)
		b, errB := os.ReadFile(to)
		if errB == nil && (errA != nil || !bytes.Equal(a, b)) {
			return fmt.Errorf("a read record already exists at %s and is not the one at %s: not rotating. Keep one of them and remove the other by hand, then run the command again", to, from)
		}
	}
	return nil
}

// moveReaderRecords moves each reader record of the old keystore to the new keystore's name, whole and unchanged. It
// runs once the rotation is final. Nothing is overwritten: an existing record with other bytes is refused, and an
// identical one is an interrupted move, which is finished. The old file is set aside, not deleted.
func moveReaderRecords(out io.Writer, oldPath, newPath string) error {
	queues, err := queueFiles(oldPath, ".consumer")
	if err != nil {
		return err
	}
	for _, q := range queues {
		from, to := readerRecordName(oldPath, q), readerRecordName(newPath, q)
		if err := moveRecord(from, to); err != nil {
			return err
		}
		fmt.Fprintf(out, "moved the read record for queue %s: %s -> %s; the old file is set aside. A running reader must be stopped first.\n", q, from, to)
	}
	return nil
}

// moveRecord copies from to a new file made exclusively, fsyncs it, reads it back, and only then sets the old file
// aside. A record that already sits at to with the same bytes is an interrupted move: it is finished.
func moveRecord(from, to string) error {
	data, err := os.ReadFile(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	existing, err := os.ReadFile(to)
	switch {
	case err == nil:
		if !bytes.Equal(existing, data) {
			return fmt.Errorf("a read record already exists at %s and is not %s: not moving", to, from)
		}
	case errors.Is(err, os.ErrNotExist):
		f, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("create %s: %w", to, err)
		}
		_, werr := f.Write(data)
		if werr == nil {
			werr = f.Sync()
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_ = os.Remove(to)
			return fmt.Errorf("write %s: %w", to, werr)
		}
		back, rerr := os.ReadFile(to)
		if rerr != nil || !bytes.Equal(back, data) {
			_ = os.Remove(to)
			return fmt.Errorf("read back %s: the copy does not match; the old record is kept at %s", to, from)
		}
	default:
		return err
	}
	return os.Rename(from, fmt.Sprintf("%s.moved-%d", from, time.Now().Unix()))
}

// queueStates lists the queues this wallet has send state for.
func queueStates(walletPath string) ([]string, error) {
	return queueFiles(walletPath, ".state")
}

// queueFiles lists the queues that have a file with this suffix beside the wallet (".state" for a sender,
// ".consumer" for a reader).
func queueFiles(walletPath, suffix string) ([]string, error) {
	dir := filepath.Dir(walletPath)
	base := filepath.Base(walletPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, base+".queue-") || !strings.HasSuffix(name, suffix) {
			continue
		}
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(name, base+".queue-"), suffix))
	}
	return out, nil
}
