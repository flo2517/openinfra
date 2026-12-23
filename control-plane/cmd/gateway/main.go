// Command gateway runs one ADR-069 ingress gateway: the intake for tenant declarations, the
// route builder that reads the replica group from the chain and each lease's endpoint from
// its signed record, the loopback route listener, and an optional SNI listener.
//
// Off by default: without --enable the command exits without listening. Every listener is
// loopback only, and a non-loopback address is refused in code. A public listener is a
// later slice with its own security read.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/gatewaychain"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

func hex32(name, s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%s must be 32 bytes of hex", name)
	}
	copy(out[:], b)
	return out, nil
}

func run() error {
	flags := flag.NewFlagSet("gateway", flag.ContinueOnError)
	enable := flags.Bool("enable", false, "start the gateway. Off by default: without it the command exits and listens on nothing")
	chainEndpoint := flags.String("chain", "", "the chain's JSON-RPC endpoint (required with --enable)")
	account := flags.String("account", "", "the gateway's account, 32 bytes of hex (required with --enable)")
	transportKey := flags.String("transport-key", "", "file holding the gateway's transport key seed as 32 bytes of hex (required with --enable)")
	consumer := flags.String("consumer", "", "the route's replica group: the consumer account, 32 bytes of hex (required with --enable)")
	commitment := flags.String("commitment", "", "the route's replica group: the commitment, 32 bytes of hex (required with --enable)")
	intakeAddr := flags.String("intake", "127.0.0.1:8090", "the intake listen address (loopback only)")
	routeAddr := flags.String("listen", "127.0.0.1:8443", "the route listen address (loopback only)")
	sniAddr := flags.String("sni-listen", "", "an optional SNI listen address (loopback only)")
	sniName := flags.String("sni-name", "", "with --sni-listen: the one host name routed to this gateway's route")
	revisionsFile := flags.String("revisions", "gateway-revisions.log", "the revision store file")
	dev := flags.Bool("dev-loopback", false, "dev only: allow loopback endpoints and plain http signed reads to loopback")
	var mailboxes multi
	flags.Var(&mailboxes, "mailbox", "a mailbox's public base URL for the signed reads (repeatable; https unless --dev-loopback)")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	if !*enable {
		fmt.Fprintln(os.Stderr, "gateway: off (pass --enable to start it)")
		return nil
	}
	if *chainEndpoint == "" || *account == "" || *transportKey == "" || *consumer == "" || *commitment == "" {
		return errors.New("--enable needs --chain, --account, --transport-key, --consumer and --commitment")
	}
	if len(mailboxes) == 0 {
		return errors.New("--enable needs at least one --mailbox for the signed reads")
	}
	acct, err := hex32("--account", *account)
	if err != nil {
		return err
	}
	cons, err := hex32("--consumer", *consumer)
	if err != nil {
		return err
	}
	comm, err := hex32("--commitment", *commitment)
	if err != nil {
		return err
	}
	seedHex, err := os.ReadFile(*transportKey)
	if err != nil {
		return err
	}
	seed, err := hex32("--transport-key", strings.TrimSpace(string(seedHex)))
	if err != nil {
		return err
	}
	signKey := ed25519.NewKeyFromSeed(seed[:])

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	now := time.Now

	rpc, err := blockchainbridge.NewRPCClient(*chainEndpoint, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	reg, err := blockchainbridge.NewReadOnlyRegistrar(rpc)
	if err != nil {
		return err
	}
	genesisCtx, genesisCancel := context.WithTimeout(ctx, 30*time.Second)
	genesisHex, err := rpc.BlockHash(genesisCtx, 0)
	genesisCancel()
	if err != nil {
		return fmt.Errorf("read the chain genesis: %w", err)
	}
	genesis, err := hex32("the chain genesis", genesisHex)
	if err != nil {
		return err
	}

	// The route: one group, read from the chain; each lease's address from its signed record.
	gw, err := gateway.New(gateway.Config{
		Enabled:                *enable,
		ListenAddr:             *routeAddr,
		AllowLoopbackEndpoints: *dev,
		AllowedObservers:       []string{gateway.SelfObserver},
		NoOwnAddresses:         true,
		Quorum:                 1,
		Now:                    now,
	})
	if err != nil {
		return err
	}
	prober, err := gateway.NewProberFor(gw, now, *dev)
	if err != nil {
		return err
	}
	records := gateway.LeaseRecordClient{
		HTTP:      &http.Client{Timeout: 5 * time.Second},
		Dev:       *dev,
		Key:       signKey,
		Account:   acct,
		Genesis:   genesis,
		Mailboxes: mailboxes,
	}
	source := gatewaychain.RouteSource{
		Chain:         reg,
		Records:       records,
		Genesis:       genesis,
		Now:           now,
		AllowLoopback: *dev,
	}
	joined, err := gateway.NewJoined(source, gateway.NewDeclared())
	if err != nil {
		return err
	}
	builder, err := gateway.NewRouteBuilder(gw, joined, prober, gateway.Group{Consumer: cons, Commitment: comm}, gateway.DefaultRouteTTL, now)
	if err != nil {
		return err
	}

	revisions, err := gateway.OpenRevisionStore(*revisionsFile, now)
	if err != nil {
		return err
	}
	defer revisions.Close()
	caller, err := gateway.NewIngressCaller(acct, genesis, gatewaychain.Leases{Chain: reg}, revisions)
	if err != nil {
		return err
	}
	intake, err := gateway.NewIntake(caller, gateway.NewDeclared(), headReader(reg, rpc))
	if err != nil {
		return err
	}
	intakeLn, err := intake.Listen(*intakeAddr)
	if err != nil {
		return err
	}

	errs := make(chan error, 4)
	go func() { errs <- intake.Serve(ctx, intakeLn) }()
	go func() { errs <- gw.Serve(ctx) }()
	go func() { errs <- builder.Run(ctx, gateway.DefaultRefreshInterval, rand.Float64) }()
	if *sniAddr != "" {
		sni, err := gateway.NewSNIListener(gateway.SNIConfig{Enabled: true, ListenAddr: *sniAddr})
		if err != nil {
			return err
		}
		if *sniName != "" {
			if err := sni.SetRoute(*sniName, gw); err != nil {
				return err
			}
		}
		go func() { errs <- sni.Serve(ctx) }()
	}
	logger.Info("gateway: started", "intake", *intakeAddr, "route", *routeAddr, "sni", *sniAddr)
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		return err
	}
}

// headReader pins one finalized head and its number for a decision.
func headReader(reg *blockchainbridge.Registrar, _ *blockchainbridge.RPCClient) gateway.HeadReader {
	return func(ctx context.Context) (string, uint64, error) {
		hash, err := reg.ReadHead(ctx)
		if err != nil {
			return "", 0, err
		}
		number, err := reg.HeaderNumberAt(ctx, hash)
		if err != nil {
			return "", 0, err
		}
		return hash, number, nil
	}
}
