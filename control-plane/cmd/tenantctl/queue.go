package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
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
	wallet      string
	agent       string
	genesisHex  string
	providerHex string
	leaseID     uint64
	queueID     string
	producerHex string
	ttl         time.Duration
}

func registerQueueFlags(fs *flag.FlagSet, f *queueFlags) {
	fs.StringVar(&f.wallet, "wallet", "", "tenant wallet seed file (required)")
	fs.StringVar(&f.agent, "agent", "", "Agent queue endpoint, loopback host:port (required)")
	fs.StringVar(&f.genesisHex, "genesis-hex", "", "chain genesis hash, 32 bytes hex (required)")
	fs.StringVar(&f.providerHex, "provider-hex", "", "receiving Agent's provider account, 32 bytes hex (required)")
	fs.Uint64Var(&f.leaseID, "lease-id", 0, "lease the consumer holds (required)")
	fs.StringVar(&f.queueID, "queue-id", "", "queue name (required)")
	fs.StringVar(&f.producerHex, "producer-hex", "", "producer short id, 32 bytes hex (required)")
	fs.DurationVar(&f.ttl, "ttl", 5*time.Minute, "how long the signed request stays valid")
}

func (f *queueFlags) check() error {
	if f.wallet == "" || f.agent == "" || f.genesisHex == "" || f.providerHex == "" || f.leaseID == 0 || f.queueID == "" || f.producerHex == "" {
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

func hex32(name, s string) ([32]byte, error) {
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
		return errors.New("usage: tenantctl queue receive|ack [flags]")
	}
	switch args[0] {
	case "receive":
		return runQueueReceive(args[1:], out)
	case "ack":
		return runQueueAck(args[1:], out)
	}
	return fmt.Errorf("unknown queue command %q (create and send are not built yet)", args[0])
}

func runQueueReceive(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue receive", flag.ContinueOnError)
	var f queueFlags
	registerQueueFlags(fs, &f)
	visibility := fs.Uint64("visibility-blocks", 10, "blocks a received message stays hidden")
	maxReceives := fs.Uint64("max-receives", 3, "receives before the message is dead-lettered")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	req := &queuev1.ReceiveRequest{
		QueueId:          []byte(f.queueID),
		VisibilityBlocks: *visibility,
		MaxReceives:      uint32(*maxReceives),
	}
	var err error
	if req.ProducerKey, err = hexBytes32(f.producerHex, "--producer-hex"); err != nil {
		return err
	}
	var resp queuev1.ReceiveResponse
	if err := callQueue(&f, "Receive", req, &resp); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"sequence":          resp.Sequence,
		"ciphertext_base64": base64.StdEncoding.EncodeToString(resp.Ciphertext),
	})
}

func runQueueAck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue ack", flag.ContinueOnError)
	var f queueFlags
	registerQueueFlags(fs, &f)
	sequence := fs.Uint64("sequence", 0, "sequence to acknowledge (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	if *sequence == 0 {
		return errors.New("--sequence is required")
	}
	req := &queuev1.AckRequest{QueueId: []byte(f.queueID), Sequence: *sequence}
	var err error
	if req.ProducerKey, err = hexBytes32(f.producerHex, "--producer-hex"); err != nil {
		return err
	}
	var resp queuev1.AckResponse
	if err := callQueue(&f, "Ack", req, &resp); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"result": resp.Result})
}

func hexBytes32(s, name string) ([]byte, error) {
	v, err := hex32(name, s)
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

	genesis, err := hex32("--genesis-hex", f.genesisHex)
	if err != nil {
		return err
	}
	provider, err := hex32("--provider-hex", f.providerHex)
	if err != nil {
		return err
	}
	body, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	// The signed payload is the exact gRPC frame: flag, length, message.
	frame := make([]byte, 5+len(body))
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(body)))
	copy(frame[5:], body)

	var nonce [callerauth.NonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	path := queueFullMethodPrefix + method
	expires := uint64(time.Now().Add(f.ttl).Unix())
	req, err := callerauth.Sign(key, genesis, provider, path, f.leaseID, nonce, expires, frame)
	if err != nil {
		return err
	}
	md := metadata.Pairs(
		"x-openinfra-caller-account", hex.EncodeToString(account[:]),
		"x-openinfra-caller-provider", hex.EncodeToString(provider[:]),
		"x-openinfra-caller-nonce", hex.EncodeToString(nonce[:]),
		"x-openinfra-caller-lease-id", strconv.FormatUint(f.leaseID, 10),
		"x-openinfra-caller-expires-at", strconv.FormatUint(expires, 10),
		"x-openinfra-caller-signature", hex.EncodeToString(req.Signature),
	)
	conn, err := grpc.NewClient(f.agent, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), 30*time.Second)
	defer cancel()
	return conn.Invoke(ctx, path, msg, resp)
}
