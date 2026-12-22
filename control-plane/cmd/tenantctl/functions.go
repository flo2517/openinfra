package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	functionsv1 "github.com/openinfra/network/protocol/generated/go/functions/v1"
)

// `tenantctl functions invoke` (ADR-061 Stage 1). The tenant signs the call
// with its wallet key (ADR-067 format). The Agent's gate verifies it before
// the handler runs.
//
// Transport (ADR-067 §1): the Agent must present a certificate carrying the
// pinned provider key, so --agent-key-hex is required. No CA is consulted.
// The Agent side that presents such a certificate is not built yet, so until
// it is, a real Agent refuses this client.
const functionsMethod = "/openinfra.functions.v1.FunctionService/Invoke"

func runFunctions(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "invoke" {
		return errors.New("usage: tenantctl functions invoke --wallet <seed> --agent <host:port> --genesis-hex <hex> --provider-hex <hex> --lease-id <n> --input <text> [--timeout-ms n] [--ttl 5m]")
	}
	flags := flag.NewFlagSet("tenantctl functions invoke", flag.ContinueOnError)
	wallet := flags.String("wallet", "", "tenant wallet seed file (required)")
	agent := flags.String("agent", "", "Agent endpoint host:port (required)")
	agentKeyHex := flags.String("agent-key-hex", "", "the Agent's pinned provider key, 32 bytes hex (required)")
	genesisHex := flags.String("genesis-hex", "", "chain genesis hash, 32 bytes hex (required)")
	providerHex := flags.String("provider-hex", "", "the Agent's provider account, 32 bytes hex (required)")
	leaseID := flags.Uint64("lease-id", 0, "the reserved lease the function runs under (required)")
	input := flags.String("input", "", "the function's input (required)")
	timeoutMS := flags.Uint64("timeout-ms", 30_000, "requested time limit in ms; the Agent clamps it")
	ttl := flags.Duration("ttl", 5*time.Minute, "how long the signed request stays valid")
	acceptGenesis := flags.Bool("accept-genesis", false, "re-pin the wallet to --genesis-hex on purpose")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *wallet == "" || *agent == "" || *agentKeyHex == "" || *genesisHex == "" || *providerHex == "" || *leaseID == 0 {
		return errors.New("--wallet, --agent, --agent-key-hex, --genesis-hex, --provider-hex and --lease-id are required")
	}
	if _, _, err := net.SplitHostPort(*agent); err != nil {
		return fmt.Errorf("--agent: %w", err)
	}
	pinKey, err := hexField32("--agent-key-hex", *agentKeyHex)
	if err != nil {
		return err
	}
	creds, err := callerauth.PinnedCredentials(ed25519.PublicKey(pinKey[:]), nil)
	if err != nil {
		return err
	}
	genesis, err := hexField32("--genesis-hex", *genesisHex)
	if err != nil {
		return err
	}
	provider, err := hexField32("--provider-hex", *providerHex)
	if err != nil {
		return err
	}

	// The wallet signs for this genesis only: a pin that differs is refused (genesis pin rule).
	if err := checkStoredGenesis(*wallet, genesis, *acceptGenesis); err != nil {
		return err
	}
	seed, err := loadWalletSeed(*wallet)
	if err != nil {
		return fmt.Errorf("wallet: %w", err)
	}
	defer zeroBytes(seed)
	key := ed25519.NewKeyFromSeed(seed)

	var nonce [callerauth.NonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	msg := &functionsv1.InvokeRequest{
		LeaseId:   *leaseID,
		Nonce:     nonce[:],
		Body:      []byte(*input),
		TimeoutMs: *timeoutMS,
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return err
	}
	headers, err := callerauth.SignedHeaders(key, genesis, provider, functionsMethod, *leaseID, *ttl, time.Now(), callerauth.GRPCFrame(encoded))
	if err != nil {
		return err
	}
	md := metadata.New(headers)
	conn, err := grpc.NewClient(*agent, grpc.WithTransportCredentials(creds))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), 60*time.Second)
	defer cancel()
	resp := &functionsv1.InvokeResponse{}
	if err := conn.Invoke(ctx, functionsMethod, msg, resp); err != nil {
		return fmt.Errorf("invoke: %w", err)
	}
	_, err = out.Write(resp.Output)
	return err
}

func hexField32(name, s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%s must be 32 bytes of hex", name)
	}
	copy(out[:], b)
	return out, nil
}
