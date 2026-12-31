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
	"github.com/openinfra/network/internal/ownname"
	"github.com/openinfra/network/internal/privatefile"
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

func randFloat() float64 { return rand.Float64() }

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
	customerList := flags.String("customer-list", "", "with --sni-listen: the customers (name, account, commitment, and the loopback intake address with its port, one per line). Each customer gets its own declaration intake on its address. Read before serving (a list that is missing or wrong stops the start), and again every 30 s; a removed customer is retired first. Off by default; not with --own-domain")
	takeDownFile := flags.String("take-down-file", "", "with --sni-listen: the names (exact host names) and customers (\"account <hex>\") taken down there, one per line. Read before serving (a list that is missing or wrong stops the start) and again every 30 s (then the list in force stays). It does not cover --listen")
	revisionsFile := flags.String("revisions", "gateway-revisions.log", "the revision store file")
	statementPins := flags.String("statement-pins", "gateway-statement-pins.json", "the file pinning each provider's composite key, written atomically (ADR-069)")
	ownDomain := flags.Bool("own-domain", false, "serve the own-domain intake (ADR-082). Off by default: no name opens without its DNS checks, which are not built yet")
	ownAddr := flags.String("own-addr", "127.0.0.1:8091", "the own-domain intake listen address (loopback only)")
	ownSuffix := flags.String("own-suffix", "", "with --own-domain: the suffix the gateway serves own names under")
	ownPair := flags.Bool("own-pair", false, "with --own-domain: take the pair request (POST /v2/pair, ADR-082 Amendment 1). Off: a declaration with a mailbox is answered 404")
	ownGroupConsumer := flags.String("own-group-consumer", "", "with --own-pair: the operator's own group account, 32 bytes of hex. A pair for a lease whose consumer is this account is refused (409), so the operator's own group is not reached through the customer route. Never put a customer's account here: its pairs would be refused")
	var ownDot, ownDoH multi
	flags.Var(&ownDot, "own-dot", "with --own-domain: a resolver as addr:port@server-name, DNS over TLS (repeatable)")
	flags.Var(&ownDoH, "own-doh", "with --own-domain: a resolver as an https URL, DNS over HTTPS (repeatable)")
	var ownOperator multi
	flags.Var(&ownOperator, "own-operator", "with --own-domain: the operator of a resolver host not in the built-in list, as host=name (repeatable; DN50)")
	ownCheckBad := flags.String("own-check-bad", "", "with --own-domain: a name signed badly on purpose; every resolver must answer SERVFAIL")
	ownCheckGood := flags.String("own-check-good", "", "with --own-domain: a correctly signed name; every resolver must answer with AD")
	ownState := flags.String("own-state", "", "with --own-domain: the own-domain state file (empty keeps it in memory)")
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
	seedHex, err := privatefile.Read(*transportKey)
	if err != nil {
		return err
	}
	seed, err := hex32("--transport-key", strings.TrimSpace(string(seedHex)))
	if err != nil {
		return err
	}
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
	var groupConsumer [32]byte
	if *ownGroupConsumer != "" {
		if groupConsumer, err = hex32("--own-group-consumer", *ownGroupConsumer); err != nil {
			return err
		}
	}
	if *ownPair != (*ownGroupConsumer != "") {
		return errors.New("--own-pair and --own-group-consumer go together: set both or neither")
	}
	if *ownPair && !*ownDomain {
		return errors.New("--own-pair needs --own-domain")
	}
	var ownResolverList []ownname.Querier
	if *ownDomain {
		if ownResolverList, err = ownResolvers(ownDot, ownDoH, ownOperator); err != nil {
			return err
		}
		if *ownCheckBad == "" || *ownCheckGood == "" {
			return errors.New("--own-domain needs --own-check-bad and --own-check-good for the start check")
		}
	}
	a, err := wire(settings{
		account:          acct,
		consumer:         cons,
		commitment:       comm,
		genesis:          genesis,
		transportKey:     ed25519.NewKeyFromSeed(seed[:]),
		mailboxes:        mailboxes,
		dev:              *dev,
		intakeAddr:       *intakeAddr,
		routeAddr:        *routeAddr,
		sniAddr:          *sniAddr,
		sniName:          *sniName,
		takeDownFile:     *takeDownFile,
		customerList:     *customerList,
		revisionsFile:    *revisionsFile,
		ownDomain:        *ownDomain,
		ownAddr:          *ownAddr,
		ownSuffix:        *ownSuffix,
		ownPair:          *ownPair,
		ownGroupConsumer: groupConsumer,
		ownStateFile:     *ownState,
		ownResolvers:     ownResolverList,
		ownStartBad:      *ownCheckBad,
		ownStartGood:     *ownCheckGood,
	}, reg, func(gw *gateway.Gateway) (gateway.EndpointProber, error) {
		p, err := newProber(gw, now, *dev, gateway.Transport{Account: acct, Key: ed25519.NewKeyFromSeed(seed[:])}, *statementPins)
		if err != nil {
			return nil, err
		}
		return p, nil
	}, now)
	if err != nil {
		return err
	}
	return a.serve(ctx, logger)
}

// newProber builds the endpoint prober and gives it the gateway's transport identity. A prober
// without one refuses every probe, so the gateway would route nothing (ADR-069 Amendment 1).
func newProber(gw *gateway.Gateway, now func() time.Time, dev bool, transport gateway.Transport, statementPin string) (*gateway.Prober, error) {
	p, err := gateway.NewProberFor(gw, now, dev)
	if err != nil {
		return nil, err
	}
	p.SetTransport(transport)
	p.SetStatementPin(statementPin)
	return p, nil
}
