package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueregistry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// `tenantctl queue receive` and `tenantctl queue ack` (ADR-060 Amendment 2).
// The tenant signs each request with its own wallet key (ADR-067 format).
// The Agent's gate verifies it and forwards it to the queue node, which
// verifies it again. The Agent address must be loopback: the signature covers
// the request, not its confidentiality, and TLS for the tenant path is not
// built yet. create and send are not here: they wait on the queue registry
// pallet and on composite producer keys.

const queueFullMethodPrefix = "/openinfra.queue.v1.QueueService/"

type queueFlags struct {
	// firstRead lets a read or ack with a keystore that a rotation made start a new read record (QG243).
	firstRead bool
	// signChainURL, set on the replicas-file path, is the chain whose finalized head gives the account and the key
	// in force for each call (ADR-067 rotation). Empty: the signing key is the account, as before.
	signChainURL  string
	wallet        string
	agent         string
	genesisHex    string
	providerHex   string
	leaseID       uint64
	queueID       string
	producerHex   string
	ttl           time.Duration
	acceptGenesis bool
	// perReplicaLease is set with --replicas-file: each replica is asked with its own lease, so --lease-id is not needed.
	perReplicaLease bool
	// dial, when set by a quorum read or ack, gives the transport for a replica: TLS checked as send checks it, or
	// plaintext on loopback.
	dial replicaDial
}

func registerQueueFlags(fs *flag.FlagSet, f *queueFlags) {
	fs.StringVar(&f.wallet, "wallet", "", "tenant wallet seed file (required)")
	fs.StringVar(&f.agent, "agent", "", "Agent queue endpoint, loopback host:port (required)")
	fs.StringVar(&f.genesisHex, "genesis-hex", "", "chain genesis hash, 32 bytes hex (required)")
	fs.StringVar(&f.providerHex, "provider-hex", "", "receiving Agent's provider account, 32 bytes hex (required)")
	fs.Uint64Var(&f.leaseID, "lease-id", 0, "live lease of the queue's owner on this provider (required)")
	fs.StringVar(&f.queueID, "queue-id", "", "queue name (required)")
	fs.StringVar(&f.producerHex, "producer-hex", "", "producer short id, 32 bytes hex (required)")
	fs.DurationVar(&f.ttl, "ttl", 5*time.Minute, "how long the signed request stays valid")
	fs.BoolVar(&f.acceptGenesis, "accept-genesis", false, "re-pin this wallet to --genesis-hex (only when you mean to use that network)")
}

// checkFor is the flag check for receive and ack: with --replicas-file the file names each replica's address,
// provider and lease, so checkQuorum is used; otherwise the single-Agent check.
func (f *queueFlags) checkFor() error {
	if f.perReplicaLease {
		return f.checkQuorum()
	}
	return f.check()
}

// checkQuorum is the flag check for the replicas-file path. The Agent endpoint, the provider and the lease are
// not asked for: the file names each of them, so a flag given for them is refused rather than trusted.
func (f *queueFlags) checkQuorum() error {
	if f.wallet == "" || f.genesisHex == "" || f.queueID == "" || f.producerHex == "" {
		return errors.New("--wallet, --genesis-hex, --queue-id and --producer-hex are required")
	}
	if f.agent != "" || f.providerHex != "" || f.leaseID != 0 {
		return errors.New("--agent, --provider-hex and --lease-id cannot be combined with --replicas-file: the file names each replica's address, provider and lease")
	}
	return nil
}

func (f *queueFlags) check() error {
	if f.wallet == "" || f.agent == "" || f.genesisHex == "" || f.providerHex == "" || (f.leaseID == 0 && !f.perReplicaLease) || f.queueID == "" || f.producerHex == "" {
		return errors.New("--wallet, --agent, --genesis-hex, --provider-hex, --lease-id, --queue-id and --producer-hex are required")
	}
	host, _, err := net.SplitHostPort(f.agent)
	if err != nil {
		return fmt.Errorf("--agent: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("--agent must be a loopback address: the tenant path has no TLS yet")
	}
	return nil
}

func queueHex32(name, s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%s must be 32 bytes of hex", name)
	}
	copy(out[:], b)
	return out, nil
}

func runQueue(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: tenantctl queue create|setup|retire|remove|consumer-key|genesis|version|send|receive|ack|dead-letters|recover [flags]\n" +
			"replicas are reached over TLS and checked against the provider's key; HTTPS_PROXY is honoured, and a proxy that cuts the TLS handshake is named in the error")
	}
	switch args[0] {
	case "receive":
		return runQueueReceive(args[1:], out)
	case "ack":
		return runQueueAck(args[1:], out)
	case "send":
		return runQueueSend(args[1:], out)
	case "check-replicas":
		return runQueueCheckReplicas(args[1:], out)
	case "create":
		return runQueueCreate(args[1:], out)
	case "setup":
		return runQueueSetup(args[1:], out)
	case "retire", "remove":
		return runQueueEnd(args[0], args[1:], out)
	case "readers":
		return runQueueReaders(args[1:], out)
	case "recover":
		return runQueueRecover(args[1:], out)
	case "dead-letters":
		return runQueueDeadLetters(args[1:], out)
	case "consumer-key":
		return runQueueConsumerKey(args[1:], out)
	case "genesis":
		return runQueueGenesis(args[1:], out)
	case "version":
		return runQueueVersion(args[1:], out)
	}
	return fmt.Errorf("unknown queue command %q", args[0])
}

func runQueueReceive(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue receive", flag.ContinueOnError)
	var f queueFlags
	registerQueueFlags(fs, &f)
	fs.BoolVar(&f.firstRead, "first-read", false, "this queue has never been read by this account, with any earlier key: start a new read record (a keystore a rotation made needs its record moved first)")
	visibility := fs.Uint64("visibility-blocks", 10, "blocks a received message stays hidden")
	maxReceives := fs.Uint64("max-receives", 3, "receives before the message is dead-lettered")
	queueIDHex := fs.String("queue-id-hex", "", "the queue id as hex (use this for queues made by `queue create` and `queue send`)")
	consumerPrivate := fs.String("consumer-private-file", "", "the consumer's hybrid private key (sealed under a passphrase, or a plain-hex key from before; mode 600): opens the payload and prints it")
	producerPub := fs.String("producer-pub-file", "", "the producer's composite public key, pinned by the consumer (hex): required with --consumer-private-file")
	src := quorumSource{timeout: defaultReplicaTimeout}
	fs.StringVar(&src.bundlePath, "bundle", "", "the owner's setup bundle: reads from the policy's replicas and delivers only on a write quorum (ADR-060 Amendment 5)")
	fs.StringVar(&src.chainURL, "chain-rpc", "", "the chain's JSON-RPC URL, to confirm the bundle at the finalized head")
	fs.StringVar(&src.pallet, "pallet", queueregistry.DefaultPallet, "the queue-registry pallet's name in the runtime")
	fs.DurationVar(&src.timeout, "replica-timeout", defaultReplicaTimeout, "how long to wait for each replica in a quorum read")
	fs.Var(&src.addresses, "replica", "the address of a replica of the policy: provider-hex@host:port (quorum read; one per replica)")
	fs.StringVar(&src.replicasPath, "replicas-file", "", "the queue's replicas, as for send: each replica is asked with its own lease (instead of --lease-id and --replica)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	queueBytes := []byte(f.queueID)
	if *queueIDHex != "" {
		b, err := hex.DecodeString(*queueIDHex)
		if err != nil || len(b) == 0 {
			return errors.New("--queue-id-hex must be hex")
		}
		queueBytes = b
		f.queueID = *queueIDHex
	}
	if err := src.useReplicasFile(&f); err != nil {
		return err
	}
	if err := f.checkFor(); err != nil {
		return err
	}
	open := *consumerPrivate != "" || *producerPub != ""
	if open && (*consumerPrivate == "" || *producerPub == "") {
		return errors.New("opening needs both --consumer-private-file and --producer-pub-file")
	}
	receives, err := checkedUint("--max-receives", *maxReceives, 1<<32-1)
	if err != nil {
		return err
	}
	req := &queuev1.ReceiveRequest{
		QueueId:          queueBytes,
		VisibilityBlocks: *visibility,
		MaxReceives:      uint32(receives),
	}
	if req.ProducerKey, err = hexBytes32(f.producerHex, "--producer-hex"); err != nil {
		return err
	}
	var sk *hybridkem.PrivateKey
	var pinned []byte
	if open && src.bundlePath == "" {
		if err := requireRecordAfterRotation(f.wallet, consumerRecordPath(f.wallet, queueBytes), f.firstRead, rotatedOnChainCheck(&f)); err != nil {
			return err
		}
	}
	if open {
		// Read the keys before the node is asked: a bad key file refuses first.
		if sk, err = readConsumerPrivateKey(*consumerPrivate); err != nil {
			return err
		}
		if pinned, err = readPinnedProducerKey(*producerPub); err != nil {
			return err
		}
	}
	if src.bundlePath != "" {
		if !open {
			return errors.New("a quorum read opens the entry: pass --consumer-private-file and --producer-pub-file")
		}
		return receiveQuorum(out, &f, queueBytes, req, src, sk, pinned)
	}
	var resp queuev1.ReceiveResponse
	if err := callQueue(&f, "Receive", req, &resp); err != nil {
		return err
	}
	if !open {
		return json.NewEncoder(out).Encode(map[string]any{
			"sequence":          resp.Sequence,
			"ciphertext_base64": base64.StdEncoding.EncodeToString(resp.Ciphertext),
		})
	}
	producer := [32]byte(req.ProducerKey)
	return recordAndOpen(out, consumerRecordPath(f.wallet, queueBytes), queueBytes, producer, &resp, pinned, sk, 0)
}

// recordAndOpen opens a received entry, checks that it continues the consumer's
// record, records the delivery and prints the plaintext. The delivery is
// recorded before anything is printed, so an ack can only follow it.
func recordAndOpen(out io.Writer, recPath string, queueBytes []byte, producer [32]byte,
	resp *queuev1.ReceiveResponse, pinned []byte, sk *hybridkem.PrivateKey, start uint64) error {
	plaintext, err := openReceived(resp, queueBytes, producer, pinned, sk)
	if err != nil {
		// Nothing is printed, and nothing is acknowledged.
		return fmt.Errorf("refused: %w", err)
	}
	// The entry must continue this consumer's acknowledged chain. The delivery
	// is recorded before anything is printed, so an ack can only follow it.
	eh, err := receivedEntryHash(resp, queueBytes, producer)
	if err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	if start > 0 {
		if err := rec.startAt(start); err != nil {
			return fmt.Errorf("refused: %w", err)
		}
	}
	if err := rec.acceptDelivery(resp.Sequence, eh, [32]byte(resp.PrevEntryHash)); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	if err := saveConsumerRecord(recPath, rec); err != nil {
		return fmt.Errorf("record the delivery; nothing printed: %w", err)
	}
	if start > 0 {
		// Once per reader: the record now names the start, so no later read prints it again.
		fmt.Fprint(readNoticeWriter, startNotice(recPath, producer, start))
	}
	return writeOpened(out, resp.Sequence, plaintext)
}

// checkDeadLetterAckFlags refuses a dead-letter settle with a quorum flag. The
// quorum path has no dead-letter settle, so it would acknowledge the message
// instead, and that cannot be undone (QG15, QG18).
func checkDeadLetterAckFlags(deadLetter bool, bundlePath string, replicas int) error {
	if !deadLetter {
		return nil
	}
	if bundlePath != "" {
		return errors.New("--dead-letter cannot be used with --bundle: the quorum ack would acknowledge the message, which cannot be undone; settle a dead letter on one node without --bundle")
	}
	if replicas > 0 {
		return errors.New("--dead-letter cannot be used with --replica: the replica ack would acknowledge the message, which cannot be undone; settle a dead letter on one node without --replica")
	}
	return nil
}

func runQueueAck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue ack", flag.ContinueOnError)
	var f queueFlags
	registerQueueFlags(fs, &f)
	fs.BoolVar(&f.firstRead, "first-read", false, "this queue has never been read by this account, with any earlier key: start a new read record (a keystore a rotation made needs its record moved first)")
	sequence := fs.Uint64("sequence", 0, "sequence to acknowledge (required)")
	skipFlag := fs.Bool("skip-unopened", false, "settle the next sequence as unreadable with this key, as a dead letter, when a quorum agrees on its sequence and --entry-hash and it does not open; needs --bundle, --chain-rpc, --consumer-private-file and --producer-pub-file")
	entryHashHex := fs.String("entry-hash", "", "the agreed entry hash of the sequence to skip, as hex (with --skip-unopened)")
	consumerPrivate := fs.String("consumer-private-file", "", "the consumer's hybrid private key (sealed under a passphrase, or a plain-hex key from before; mode 600), to prove the entry does not open (with --skip-unopened)")
	producerPub := fs.String("producer-pub-file", "", "the producer's composite public key, pinned by the consumer (hex; with --skip-unopened)")
	deadLetter := fs.Bool("dead-letter", false, "settle the opened sequence as a dead letter instead of acknowledging it (ADR-060 Amendment 7); single-node only")
	queueIDHex := fs.String("queue-id-hex", "", "the queue id as hex (use this for queues made by `queue create` and `queue send`)")
	src := quorumSource{timeout: defaultReplicaTimeout}
	fs.StringVar(&src.bundlePath, "bundle", "", "the owner's setup bundle: acknowledges at every replica and counts a write quorum (Amendment 5)")
	fs.StringVar(&src.chainURL, "chain-rpc", "", "the chain's JSON-RPC URL, to confirm the bundle at the finalized head")
	fs.StringVar(&src.pallet, "pallet", queueregistry.DefaultPallet, "the queue-registry pallet's name in the runtime")
	fs.DurationVar(&src.timeout, "replica-timeout", defaultReplicaTimeout, "how long to wait for each replica")
	fs.Var(&src.addresses, "replica", "the address of a replica of the policy: provider-hex@host:port (quorum ack; one per replica)")
	fs.StringVar(&src.replicasPath, "replicas-file", "", "the queue's replicas, as for send: each replica is acked with its own lease (instead of --lease-id and --replica)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	queueBytes := []byte(f.queueID)
	if *queueIDHex != "" {
		b, err := hex.DecodeString(*queueIDHex)
		if err != nil || len(b) == 0 {
			return errors.New("--queue-id-hex must be hex")
		}
		queueBytes = b
		f.queueID = *queueIDHex
	}
	if err := src.useReplicasFile(&f); err != nil {
		return err
	}
	if err := f.checkFor(); err != nil {
		return err
	}
	if *sequence == 0 {
		return errors.New("--sequence is required")
	}
	if *deadLetter && src.replicasPath != "" {
		return errors.New("--dead-letter cannot be used with --replicas-file: the quorum ack would acknowledge the message, which cannot be undone; settle a dead letter on one node without --replicas-file")
	}
	if err := checkDeadLetterAckFlags(*deadLetter, src.bundlePath, len(src.addresses)); err != nil {
		return err
	}
	producer, err := queueHex32("--producer-hex", f.producerHex)
	if err != nil {
		return err
	}
	if *skipFlag {
		if src.bundlePath == "" || src.chainURL == "" {
			return errors.New("--skip-unopened needs --bundle and --chain-rpc: the skip is a quorum settle")
		}
		if *entryHashHex == "" || *consumerPrivate == "" || *producerPub == "" {
			return errors.New("--skip-unopened needs --entry-hash, --consumer-private-file and --producer-pub-file")
		}
		hashBytes, err := hexBytes32(*entryHashHex, "--entry-hash")
		if err != nil {
			return err
		}
		sk, err := readConsumerPrivateKey(*consumerPrivate)
		if err != nil {
			return err
		}
		pinned, err := readPinnedProducerKey(*producerPub)
		if err != nil {
			return err
		}
		return skipUnopened(out, &f, queueBytes, producer, *sequence, [32]byte(hashBytes), sk, pinned, src)
	}
	if src.bundlePath != "" {
		return ackQuorum(out, &f, queueBytes, producer, *sequence, src)
	}
	// Only an entry this consumer opened (and verified against its record) can
	// be acknowledged. The check comes before the node is asked.
	recPath := consumerRecordPath(f.wallet, queueBytes)
	if err := requireRecordAfterRotation(f.wallet, recPath, f.firstRead, rotatedOnChainCheck(&f)); err != nil {
		return err
	}
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return err
	}
	// A queue this consumer has read through its policy is acked at a quorum
	// only: the single-node ack would acknowledge at one replica (Amendment 5).
	if rec.Quorum {
		return errors.New("this queue is read through its policy: acknowledge with --bundle, which counts a write quorum")
	}
	if rec.Delivered == nil || rec.Delivered.Sequence != *sequence {
		return fmt.Errorf("sequence %d was not opened by this consumer; open it with --consumer-private-file and --producer-pub-file first", *sequence)
	}
	if rec.Delivered.Unopened {
		return errSkipNotFinished(*sequence)
	}
	// QA3b: the ack carries the hash the consumer delivered; the node checks it.
	eh, err := hex.DecodeString(rec.Delivered.EntryHash)
	if err != nil || len(eh) != 32 {
		return errors.New("the consumer record has no entry hash for the opened sequence; refusing")
	}
	req := &queuev1.AckRequest{QueueId: queueBytes, ProducerKey: producer[:], Sequence: *sequence, EntryHash: eh}
	var resp queuev1.AckResponse
	if *deadLetter {
		// ADR-060 Amendment 7: the consumer settles a dead letter explicitly. The node
		// keeps it for this consumer only; the consumer's record moves past it.
		req.DeadLetter = true
		if err := callQueue(&f, "Ack", req, &resp); err != nil {
			return err
		}
		if err := rec.deadLetter(*sequence); err != nil {
			return err
		}
		if err := saveConsumerRecord(recPath, rec); err != nil {
			return fmt.Errorf("the node dead-lettered sequence %d but the consumer record is not saved: %w", *sequence, err)
		}
		return json.NewEncoder(out).Encode(map[string]any{"result": resp.Result})
	}
	if err := callQueue(&f, "Ack", req, &resp); err != nil {
		return err
	}
	if err := rec.acknowledge(*sequence); err != nil {
		return err
	}
	if err := saveConsumerRecord(recPath, rec); err != nil {
		return fmt.Errorf("the node acknowledged sequence %d but the consumer record is not saved: %w", *sequence, err)
	}
	return json.NewEncoder(out).Encode(map[string]any{"result": resp.Result})
}

func hexBytes32(s, name string) ([]byte, error) {
	v, err := queueHex32(name, s)
	if err != nil {
		return nil, err
	}
	return v[:], nil
}

// callQueue signs one request with the wallet key and sends it to the Agent.
func callQueue(f *queueFlags, method string, msg proto.Message, resp proto.Message) error {
	seed, err := loadWalletSeed(f.wallet)
	if err != nil {
		return fmt.Errorf("wallet: %w", err)
	}
	defer zeroBytes(seed)
	key := ed25519.NewKeyFromSeed(seed)
	var account [32]byte
	copy(account[:], key.Public().(ed25519.PublicKey))

	genesis, err := queueHex32("--genesis-hex", f.genesisHex)
	if err != nil {
		return err
	}
	provider, err := queueHex32("--provider-hex", f.providerHex)
	if err != nil {
		return err
	}
	body, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	path := queueFullMethodPrefix + method
	if err := checkStoredGenesis(f.wallet, genesis, f.acceptGenesis); err != nil {
		return err
	}
	var headers map[string]string
	if f.signChainURL != "" {
		// Rotation-aware: the account and the key in force come from the finalized chain, read before sending (QG200).
		acct, inForce, err := chainSigningAccount(f.signChainURL, genesis, key)
		if err != nil {
			return err
		}
		headers, err = callerauth.SignedHeadersFor(key, acct, inForce, genesis, provider, path, f.leaseID, f.ttl, time.Now(), callerauth.GRPCFrame(body))
		if err != nil {
			return err
		}
	} else {
		headers, err = callerauth.SignedHeaders(key, genesis, provider, path, f.leaseID, f.ttl, time.Now(), callerauth.GRPCFrame(body))
		if err != nil {
			return err
		}
	}
	pairs := make([]string, 0, 2*len(headers))
	for k, v := range headers {
		pairs = append(pairs, k, v)
	}
	md := metadata.Pairs(pairs...)
	var creds credentials.TransportCredentials = insecure.NewCredentials()
	if f.dial != nil {
		provider, err := queueHex32("--provider-hex", f.providerHex)
		if err != nil {
			return err
		}
		creds, err = f.dial(f.agent, provider)
		if err != nil {
			return fmt.Errorf("replica %s: %w", f.agent, err)
		}
	}
	conn, err := grpc.NewClient(f.agent, grpc.WithTransportCredentials(creds), nodeWords())
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), 30*time.Second)
	defer cancel()
	return conn.Invoke(ctx, path, msg, resp)
}

// runQueueDeadLetters lists and opens this consumer's dead-lettered entries
// (ADR-060 Amendment 5). It is read-only: nothing is acknowledged or recorded.
// With --replica it asks each replica and prints each sequence once.
func runQueueDeadLetters(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue dead-letters", flag.ContinueOnError)
	var f queueFlags
	registerQueueFlags(fs, &f)
	queueIDHex := fs.String("queue-id-hex", "", "the queue id as hex (use this for queues made by `queue create` and `queue send`)")
	consumerPrivate := fs.String("consumer-private-file", "", "the consumer's hybrid private key (sealed under a passphrase, or a plain-hex key from before; mode 600): opens the bodies")
	producerPub := fs.String("producer-pub-file", "", "the producer's composite public key, pinned by the consumer (hex)")
	src := quorumSource{timeout: defaultReplicaTimeout}
	fs.DurationVar(&src.timeout, "replica-timeout", defaultReplicaTimeout, "how long to wait for each replica")
	var addresses remoteReplicaList
	fs.Var(&addresses, "replica", "a replica of the policy: provider-hex@host:port (one per replica; without it, --agent is asked)")
	fs.StringVar(&src.bundlePath, "bundle", "", "the owner's setup bundle: its replica list is checked against the finalized chain (needed for replicas off loopback)")
	fs.StringVar(&src.chainURL, "chain-rpc", "", "the chain's JSON-RPC URL, to confirm the bundle at the finalized head (needed for replicas off loopback)")
	fs.StringVar(&src.pallet, "pallet", queueregistry.DefaultPallet, "the queue-registry pallet's name in the runtime")
	fs.StringVar(&src.replicasPath, "replicas-file", "", "the queue's replicas, each with its own lease (as for send); needs --bundle and --chain-rpc")
	if err := fs.Parse(args); err != nil {
		return err
	}
	queueBytes := []byte(f.queueID)
	if *queueIDHex != "" {
		b, err := hex.DecodeString(*queueIDHex)
		if err != nil || len(b) == 0 {
			return errors.New("--queue-id-hex must be hex")
		}
		queueBytes = b
		f.queueID = *queueIDHex
	}
	if src.replicasPath != "" {
		// the file names each replica's address, provider and lease, so the Agent flags are not asked for.
		if err := f.checkQuorum(); err != nil {
			return err
		}
	} else if err := f.check(); err != nil {
		return err
	}
	if *consumerPrivate == "" || *producerPub == "" {
		return errors.New("reading dead letters opens them: pass --consumer-private-file and --producer-pub-file")
	}
	replicas, err := deadLetterReplicas(&f, src, replicaList(addresses))
	if err != nil {
		return err
	}
	producer, err := hexBytes32(f.producerHex, "--producer-hex")
	if err != nil {
		return err
	}
	sk, err := readConsumerPrivateKey(*consumerPrivate)
	if err != nil {
		return err
	}
	pinned, err := readPinnedProducerKey(*producerPub)
	if err != nil {
		return err
	}
	return readDeadLetters(out, &f, queueBytes, [32]byte(producer), sk, pinned, replicas)
}

// readDeadLetters asks each replica (or, with none, the agent in f) for the
// consumer's dead letters and prints each sequence once, opened.
func readDeadLetters(out io.Writer, f *queueFlags, queueBytes []byte, producer [32]byte,
	sk *hybridkem.PrivateKey, pinned []byte, replicas []replicaRef) error {
	type target struct {
		flags queueFlags
	}
	var targets []target
	if len(replicas) == 0 {
		targets = append(targets, target{*f})
	}
	for _, r := range replicas {
		fr := *f
		fr.agent = r.addr
		fr.providerHex = r.providerHex
		fr.leaseID = replicaLease(r, f.leaseID)
		targets = append(targets, target{fr})
	}
	seen := map[uint64]bool{}
	for _, t := range targets {
		var after uint64
		for {
			req := &queuev1.DeadLetterReadRequest{QueueId: queueBytes, ProducerKey: producer[:], AfterSequence: after}
			var resp queuev1.DeadLetterReadResponse
			if err := callQueue(&t.flags, "DeadLetterRead", req, &resp); err != nil {
				return fmt.Errorf("dead letters from %s: %w", t.flags.agent, err)
			}
			for _, e := range resp.Entries {
				if seen[e.Sequence] {
					continue
				}
				plaintext, err := openReceived(e, queueBytes, producer, pinned, sk)
				if err != nil {
					return fmt.Errorf("dead letter %d does not open: %w", e.Sequence, err)
				}
				seen[e.Sequence] = true
				if err := writeOpened(out, e.Sequence, plaintext); err != nil {
					return err
				}
			}
			next, done, err := nextDeadLetterPage(after, &resp)
			if err != nil {
				return fmt.Errorf("dead letters from %s: %w", t.flags.agent, err)
			}
			if done {
				break
			}
			after = next
		}
	}
	return nil
}

// nextDeadLetterPage decides whether to ask for another page. It refuses a
// page that says more follow but has no entries, and a page whose cursor does
// not move past the one asked for, so a faulty node cannot make the read loop.
func nextDeadLetterPage(after uint64, resp *queuev1.DeadLetterReadResponse) (next uint64, done bool, err error) {
	if !resp.More {
		return 0, true, nil
	}
	if len(resp.Entries) == 0 {
		return 0, false, errors.New("a page is empty but says more follow; refusing")
	}
	if resp.NextAfter <= after {
		return 0, false, errors.New("the page did not advance")
	}
	return resp.NextAfter, false, nil
}

// deadLetterReplicas sets up the replicas of a dead-letter read. On loopback the read needs neither --bundle nor
// --chain-rpc. A replica off loopback is dialed over TLS, checked against the finalized chain, so both flags are
// required then; without them the read refuses, and it never dials plaintext off loopback.
func deadLetterReplicas(f *queueFlags, src quorumSource, addrs replicaList) ([]replicaRef, error) {
	if src.replicasPath != "" && len(addrs) > 0 {
		return nil, errors.New("use either --replicas-file or --replica, not both")
	}
	if src.replicasPath != "" && (src.bundlePath == "" || src.chainURL == "") {
		return nil, errors.New("--replicas-file needs --bundle and --chain-rpc: the replicas it names are confirmed by the bundle")
	}
	remote := anyRemote([]replicaRef(addrs))
	if src.replicasPath == "" && !remote && src.bundlePath == "" && src.chainURL == "" {
		return []replicaRef(addrs), nil
	}
	if src.bundlePath == "" || src.chainURL == "" {
		if !remote {
			return nil, errors.New("--bundle and --chain-rpc are optional here, but give both or neither")
		}
		return nil, errors.New("a replica off loopback needs --bundle and --chain-rpc: the replica's certificate is checked against the finalized chain; the read refuses without them and never dials plaintext")
	}
	queueBytes, err := hex.DecodeString(f.queueID)
	if err != nil || len(queueBytes) == 0 {
		return nil, errors.New("--queue-id-hex must be hex")
	}
	pol, err := recoverPolicyLoader(src.bundlePath, src.chainURL, src.pallet, queueBytes)
	if err != nil {
		return nil, fmt.Errorf("refusing: the replica set and quorum are not confirmed by the finalized chain: %w", err)
	}
	if err := setReplicaDial(f, src, pol.replicas); err != nil {
		return nil, fmt.Errorf("refusing: %w", err)
	}
	if src.replicasPath != "" {
		routes, err := loadReplicasFile(src.replicasPath)
		if err != nil {
			return nil, fmt.Errorf("refusing: %w", err)
		}
		return bindRoutes(pol.replicas, routes)
	}
	return bindReplicas(pol.replicas, addrs)
}
