package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuepayload"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/pkg/tenantwallet"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// `tenantctl queue send` (ADR-060 §Entry, ADR-050 composite producer key).
//
// The command seals the plaintext itself to the consumer's hybrid key
// (queuepayload), so an unsealed payload never leaves the process.
//
// The producer state lives beside the wallet, one file per queue. Before any
// request leaves, the signed entry is written durably as "pending", so a crash
// at any later point can only resend the SAME bytes: the node answers
// already_stored for them, and a new seal or signature for the same sequence is
// never made (that would be a fork, ADR-070 single writer). A pending entry is
// resent without reading the payload, so the plaintext is not kept on disk. A
// corrupt state file is refused, never reset to sequence zero.

const queueProducerContext = "openinfra-queue-entry-v1"

// maxQueueTimeout bounds the request, not the chain wait.
const maxQueueTimeout = 60 * time.Second

type producerState struct {
	// QueueID and ProducerKey are the bytes this state belongs to, as hex. A
	// state file that names other bytes is refused, so a spelling of the queue
	// id can't start a second chain.
	QueueID       string       `json:"queue_id"`
	ProducerKey   string       `json:"producer_key"`
	Sequence      uint64       `json:"sequence"`
	PrevEntryHash string       `json:"prev_entry_hash"`
	Pending       *pendingSend `json:"pending,omitempty"`
	// Abandoned keeps entries that no replica can accept any more (ADR-060
	// Amendment 4), with their bytes, so the abandon can be checked later.
	Abandoned []pendingSend `json:"abandoned,omitempty"`
	// Version is the queue's policy version of the last entry a quorum accepted from this producer. It is saved
	// with that entry's sequence. 0 is a state from before this field, or one that never sent to a quorum: it is
	// read as version 1. Pins are per version, so an earlier version's entries never count for a new one.
	Version uint32 `json:"version,omitempty"`
}

// queueVersion is the policy version the producer's entries were sent under.
func (st producerState) queueVersion() uint32 {
	if st.Version == 0 {
		return 1
	}
	return st.Version
}

type pendingSend struct {
	Sequence       uint64 `json:"sequence"`
	EntryHash      string `json:"entry_hash"`
	CiphertextHash string `json:"ciphertext_hash"`
	Request        string `json:"request"` // base64 of the marshaled AppendRequest
}

// stateSaveHook is a test seam: when set, it runs before each state write and
// a non-nil error fails that write.
var stateSaveHook func() error

// sealFunc seals one payload for the entry at (producer, sequence). It returns
// the sealed body and the payload hash that goes into the entry.
type sealFunc func(producer [32]byte, sequence uint64) (ciphertext []byte, payloadHash [32]byte, err error)

func loadProducerState(path string) (producerState, error) {
	var st producerState
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("read producer state: %w", err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("producer state %s is corrupt; refusing to reset the sequence: %w", path, err)
	}
	return st, nil
}

func saveProducerState(path string, st producerState) error {
	if stateSaveHook != nil {
		if err := stateSaveHook(); err != nil {
			return err
		}
	}
	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeStateAtomic(path, blob)
}

// writeStateAtomic writes a temp file, syncs it, renames it over path, and syncs
// the directory, so the rename itself is durable before the send proceeds.
func writeStateAtomic(path string, blob []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(blob); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// buildEntry signs one queue entry as the producer. The node verifies the same
// core bytes (queueentry.CoreBytes) against the composite public key.
func buildEntry(ck *compositesig.PrivateKey, queueID, group []byte, prev [32]byte, seq, deadline uint64,
	ciphertext []byte, payloadHash [32]byte) (*queuev1.AppendRequest, [32]byte, error) {
	var zero [32]byte
	ctHash := sha256.Sum256(ciphertext)
	producer := compositesig.ShortID(ck.PublicKey())
	e := queueentry.Entry{
		QueueID: queueID, ProducerKey: producer, Sequence: seq, PrevEntryHash: prev,
		Group: group, PayloadHash: payloadHash, CiphertextHash: ctHash, Deadline: deadline,
	}
	if err := e.Validate(); err != nil {
		return nil, zero, err
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		return nil, zero, err
	}
	sig, err := ck.Sign(queueProducerContext, core)
	if err != nil {
		return nil, zero, err
	}
	eh, err := queueentry.EntryHash(e)
	if err != nil {
		return nil, zero, err
	}
	req := &queuev1.AppendRequest{
		QueueId: queueID, ProducerKey: producer[:], Sequence: seq, PrevEntryHash: prev[:],
		Group: group, PayloadHash: payloadHash[:], CiphertextHash: ctHash[:], Deadline: deadline,
		CompositePublicKey: ck.PublicKey(), ProducerSignature: sig, Ciphertext: ciphertext,
	}
	return req, eh, nil
}

// sendEntry is sendEntryAt for a send to one copy, which has no queue version and no pins.
func sendEntry(ctx context.Context, statePath string, ck *compositesig.PrivateKey, queueID, group []byte, deadline uint64,
	seal sealFunc, transport func(context.Context, *queuev1.AppendRequest) (string, error)) (uint64, string, error) {
	return sendEntryAt(ctx, 0, statePath, ck, queueID, group, deadline, seal, transport)
}

// sendEntryAt advances the producer chain by one entry. A pending entry is always
// finished first, from its stored bytes; seal is called only for a new entry. An accepted
// entry's sequence and the queue version it was sent at are saved in one write.
func sendEntryAt(ctx context.Context, version uint32, statePath string, ck *compositesig.PrivateKey, queueID, group []byte, deadline uint64,
	seal sealFunc, transport func(context.Context, *queuev1.AppendRequest) (string, error)) (uint64, string, error) {
	st, err := loadProducerState(statePath)
	if err != nil {
		return 0, "", err
	}
	producer := compositesig.ShortID(ck.PublicKey())
	if st.QueueID != "" && (st.QueueID != hex.EncodeToString(queueID) || st.ProducerKey != hex.EncodeToString(producer[:])) {
		return 0, "", errors.New("the state file belongs to another queue or producer; refusing")
	}
	st.QueueID = hex.EncodeToString(queueID)
	st.ProducerKey = hex.EncodeToString(producer[:])
	if st.Pending == nil {
		var prev [32]byte
		if st.PrevEntryHash != "" {
			b, err := hex.DecodeString(st.PrevEntryHash)
			if err != nil || len(b) != 32 {
				return 0, "", errors.New("producer state: bad prev_entry_hash")
			}
			copy(prev[:], b)
		}
		seq := st.Sequence + 1
		ciphertext, payloadHash, err := seal(producer, seq)
		if err != nil {
			return 0, "", fmt.Errorf("seal the payload: %w", err)
		}
		req, eh, err := buildEntry(ck, queueID, group, prev, seq, deadline, ciphertext, payloadHash)
		if err != nil {
			return 0, "", err
		}
		raw, err := proto.Marshal(req)
		if err != nil {
			return 0, "", err
		}
		ctHash := sha256.Sum256(ciphertext)
		st.Pending = &pendingSend{
			Sequence: seq, EntryHash: hex.EncodeToString(eh[:]),
			CiphertextHash: hex.EncodeToString(ctHash[:]), Request: base64.StdEncoding.EncodeToString(raw),
		}
		// Durable before anything leaves the process.
		if err := saveProducerState(statePath, st); err != nil {
			return 0, "", fmt.Errorf("record the pending entry: %w", err)
		}
	}

	raw, err := base64.StdEncoding.DecodeString(st.Pending.Request)
	if err != nil {
		return 0, "", fmt.Errorf("pending request: %w", err)
	}
	var req queuev1.AppendRequest
	if err := proto.Unmarshal(raw, &req); err != nil {
		return 0, "", fmt.Errorf("pending request: %w", err)
	}
	result, err := transport(ctx, &req)
	if err != nil {
		return 0, "", fmt.Errorf("sequence %d stays pending; run again to resend the same entry: %w", st.Pending.Sequence, err)
	}
	if result != "stored" && result != "already_stored" {
		return 0, "", fmt.Errorf("sequence %d: unexpected answer %q; the pending entry is kept and is not sent again as a new entry. "+
			"The node may already hold other bytes at this sequence (a fork), so this command cannot tell which entry the chain has. "+
			"The queue stays stuck until a recovery command asks the node what it holds", st.Pending.Sequence, result)
	}
	seq := st.Pending.Sequence
	st.Sequence = seq
	st.PrevEntryHash = st.Pending.EntryHash
	st.Pending = nil
	if version != 0 {
		st.Version = version
	}
	if err := saveProducerState(statePath, st); err != nil {
		return seq, result, fmt.Errorf("sequence %d was accepted but the local state is not saved; run again and the node will answer already_stored: %w", seq, err)
	}
	return seq, result, nil
}

// readConsumerKey reads the consumer's published hybrid public key: hex, in a
// file, with whitespace ignored.
func readConsumerKey(path string) (*hybridkem.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --consumer-key-file: %w", err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		return nil, errors.New("--consumer-key-file must hold hex")
	}
	pk, err := hybridkem.NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("--consumer-key-file: %w", err)
	}
	return pk, nil
}

func runQueueSend(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue send", flag.ContinueOnError)
	walletPath := fs.String("wallet", "", "tenant wallet seed file or keystore (the producer's Ed25519 key)")
	agent := fs.String("agent", "", "the Agent's loopback address (the queue RPCs are forwarded there)")
	genesisHex := fs.String("genesis-hex", "", "the chain's genesis hash, 32 bytes of hex")
	acceptGenesis := fs.Bool("accept-genesis", false, "re-pin this wallet to --genesis-hex (only when you mean to use that network)")
	providerHex := fs.String("provider-hex", "", "the provider's account, 32 bytes of hex")
	leaseID := fs.Uint64("lease-id", 0, "live lease of the queue's owner on this provider")
	queueIDHex := fs.String("queue-id-hex", "", "the queue id from `queue create`, hex")
	consumerKeyFile := fs.String("consumer-key-file", "", "the consumer's published hybrid public key, hex")
	payloadFile := fs.String("payload-file", "", "the plaintext to seal and send (not read when a send is already pending)")
	group := fs.String("group", "", "optional FIFO group name (at most 64 bytes)")
	deadline := fs.Uint64("deadline-block", 0, "the finalized block by which the message must be consumed")
	ttl := fs.Duration("ttl", 5*time.Minute, "how long the signed request may live (at most 5m)")
	firstSend := fs.Bool("first-send", false, "allow the first send for this queue (no state file yet), or the first send after its list of nodes changed")
	replicasPath := fs.String("replicas-file", "", "the queue's five replicas (provider, url, certificate); sends to a quorum of W=3 (ADR-084)")
	bundlePath := fs.String("bundle-file", "", "the owner's signed setup bundle for this queue (needed with --replicas-file)")
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc); needed with --replicas-file")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	pinsDir := fs.String("pins-dir", "", "directory of the queue's pin file (default: the wallet's directory)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *queueIDHex == "" || *consumerKeyFile == "" || *deadline == 0 {
		return errors.New("missing required flags: --wallet, --queue-id-hex, --consumer-key-file and --deadline-block")
	}
	if (*agent == "") == (*replicasPath == "") {
		return errors.New("pass exactly one of --replicas-file (the replicated send, a confirmed write at W=3 of R=5) or --agent (one Agent: a single copy, NOT a confirmed write)")
	}
	quorum := *replicasPath != ""
	if quorum && (*bundlePath == "" || *chainRPC == "") {
		return errors.New("--replicas-file needs --bundle-file and --chain")
	}
	queueID, err := hex.DecodeString(*queueIDHex)
	if err != nil || len(queueID) == 0 {
		return errors.New("--queue-id-hex must be hex")
	}
	consumer, err := readConsumerKey(*consumerKeyFile)
	if err != nil {
		return err
	}

	// The state path is named from the decoded bytes, lower-case, so another
	// spelling of the same id finds the same state.
	statePath := *walletPath + ".queue-" + hex.EncodeToString(queueID) + ".state"
	release, err := acquireSendLock(statePath)
	if err != nil {
		return err
	}
	defer release()
	if _, err := os.Stat(statePath); errors.Is(err, os.ErrNotExist) && !*firstSend {
		return errors.New("no state for this queue: pass --first-send for its first send, so a lost state file cannot restart the chain by accident")
	}
	st, err := loadProducerState(statePath)
	if err != nil {
		return err
	}
	var plaintext []byte
	if st.Pending == nil {
		if *payloadFile == "" {
			return errors.New("no send is pending: --payload-file is required")
		}
		plaintext, err = os.ReadFile(*payloadFile)
		if err != nil {
			return fmt.Errorf("read --payload-file: %w", err)
		}
		defer clearBytes(plaintext)
	} else {
		if *payloadFile != "" {
			// Nothing is sent for this payload: refuse, so a script does not read success.
			return fmt.Errorf("sequence %d is pending: the new --payload-file was not sent; run again without it to resend the pending entry", st.Pending.Sequence)
		}
		fmt.Fprintf(out, "sequence %d is pending: resending it\n", st.Pending.Sequence)
	}

	genesis, err := queueHex32("--genesis-hex", *genesisHex)
	if err != nil {
		return err
	}
	if err := checkStoredGenesis(*walletPath, genesis, *acceptGenesis); err != nil {
		return err
	}

	var passphrase tenantwallet.PassphraseFunc = memoPassphrase(promptPassphrase)
	edSeed, err := tenantwallet.LoadSeed(*walletPath, passphrase, os.Stderr)
	if err != nil {
		return err
	}
	defer tenantwallet.Zero(edSeed)
	mlSeed, err := loadOrCreateMLDSASeed(*walletPath, passphrase)
	if err != nil {
		return err
	}
	defer tenantwallet.Zero(mlSeed)
	full := append(append([]byte(nil), edSeed...), mlSeed...)
	defer tenantwallet.Zero(full)
	ck, err := compositesig.NewPrivateKey(compositesig.Composite65, full)
	if err != nil {
		return err
	}

	producerKey := compositesig.ShortID(ck.PublicKey())
	seal := func(producer [32]byte, sequence uint64) ([]byte, [32]byte, error) {
		return queuepayload.Seal(consumer, queueID, producer, sequence, plaintext)
	}
	ctx, cancel := context.WithTimeout(context.Background(), maxQueueTimeout)
	defer cancel()

	var transport func(context.Context, *queuev1.AppendRequest) (string, error)
	var sendVersion uint32
	if quorum {
		routes, err := loadReplicasFile(*replicasPath)
		if err != nil {
			return err
		}
		bundle, err := readBundleFile(*bundlePath)
		if err != nil {
			return err
		}
		if !bytes.Equal(bundle.QueueID, queueID) {
			return errors.New("--bundle-file is for another queue")
		}
		dir := *pinsDir
		if dir == "" {
			dir = filepath.Dir(*walletPath)
		}
		sendVersion = bundle.Version
		setup, err := openQuorumSend(ctx, bundle, routes, *chainRPC, *trustRPC, dir, st, *firstSend,
			*walletPath, *acceptGenesis, edSeed, genesis, *ttl, time.Now)
		if err != nil {
			return err
		}
		defer setup.close()
		transport = quorumTransport(setup.producer, out)
	} else {
		qf := &queueFlags{wallet: *walletPath, agent: *agent, genesisHex: *genesisHex, acceptGenesis: *acceptGenesis,
			providerHex: *providerHex, leaseID: *leaseID, ttl: *ttl,
			queueID: *queueIDHex, producerHex: hex.EncodeToString(producerKey[:])}
		if err := qf.check(); err != nil {
			return err
		}
		fmt.Fprintln(out, "warning: --agent sends to one copy only: this is not a confirmed write (a quorum needs W=3 of R=5, use --replicas-file)")
		transport = func(_ context.Context, req *queuev1.AppendRequest) (string, error) {
			var resp queuev1.AppendResponse
			if err := callQueue(qf, "Append", req, &resp); err != nil {
				return "", err
			}
			return resp.Result, nil
		}
	}
	seq, result, err := sendEntryAt(ctx, sendVersion, statePath, ck, queueID, []byte(*group), *deadline, seal, transport)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "sequence: %d\nresult: %s\n", seq, result)
	return nil
}

// quorumPinState says whether the queue's pin file must already exist at this version (hasEntries), and whether
// a version with no pins may take its first pin now (allowNew, only by the explicit --first-send). Entries
// sent under an earlier version do not count for this one. Pins are written before anything is sent, so a
// pending first entry with no pin file was never sent: it is not a reason to refuse (QG68).
func quorumPinState(st producerState, version uint32, firstSend bool) (hasEntries, allowNew bool) {
	return st.Sequence > 0 && st.queueVersion() == version, firstSend || st.Sequence == 0
}

// openSendPins opens the queue's pin file for a send at version. A producer that has sent before must still hold
// the pins of the version it sent at, also when the queue has moved to a new one: a lost pin file is refused and
// is never taken for a new version. A new version takes its first pins only by --first-send.
func openSendPins(dir string, genesis [32]byte, queueID []byte, version uint32, st producerState, firstSend bool) (*queuequorum.Pins, error) {
	hasEntries, allowNew := quorumPinState(st, version, firstSend)
	pins, err := queuequorum.OpenPins(dir, genesis, queueID, version, hasEntries)
	if err != nil {
		return nil, err
	}
	if st.Sequence > 0 && !pins.HasVersion() {
		if st.Version > version {
			return nil, fmt.Errorf("this wallet last sent at version %d of the queue, and the chain endpoint says the queue is at version %d: refusing; use an endpoint that is up to date", st.Version, version)
		}
		if !pins.HoldsPinsAt(st.Version) {
			return nil, fmt.Errorf("this wallet has sent to the queue before, but its pin file (the node keys it accepted) is missing or incomplete in %s: refusing, also with --first-send; restore the file from a backup, or name its directory with --pins-dir", dir)
		}
		if !allowNew {
			return nil, fmt.Errorf("the queue's list of nodes or its policy changed: it is now at version %d, and this wallet has not sent since. Nothing was sent. "+
				"If the queue's owner made this change, run the same command once more with --first-send: it accepts the nodes the chain lists for version %d. If nobody made it, do not send, and ask the owner", version, version)
		}
	}
	if allowNew {
		pins.AllowNewVersion()
	}
	return pins, nil
}

// acquireSendLock takes an exclusive, non-blocking lock on the state path's
// sibling lock file. Two sends for one queue can't interleave: the second is
// refused at once, before it reads or writes any state.
func acquireSendLock(statePath string) (func(), error) {
	f, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another send for this queue is running; wait for it to finish")
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// memoPassphrase asks once per process, so the wallet and the ML-DSA seed share
// one prompt.
func memoPassphrase(prompt func(string) ([]byte, error)) tenantwallet.PassphraseFunc {
	var cached []byte
	return func(p string) ([]byte, error) {
		if cached == nil {
			pass, err := prompt(p)
			if err != nil {
				return nil, err
			}
			cached = append([]byte(nil), pass...)
			tenantwallet.Zero(pass)
		}
		return append([]byte(nil), cached...), nil
	}
}
