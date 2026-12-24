package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/gatewaychain"
)

// chainReads is what the command reads from the chain: the lease reads of gatewaychain
// (which include the route source's reads) and the head.
type chainReads interface {
	gatewaychain.RouteChain
	ReadHead(ctx context.Context) (string, error)
}

// settings is the command's configuration, after its flags are parsed.
type settings struct {
	account, consumer, commitment, genesis  [32]byte
	transportKey                            ed25519.PrivateKey
	mailboxes                               []string
	dev                                     bool
	intakeAddr, routeAddr, sniAddr, sniName string
	revisionsFile                           string
}

// app is one running gateway: the intake, the route, the builder and the optional SNI listener.
type app struct {
	intake    *gateway.Intake
	intakeLn  net.Listener
	gw        *gateway.Gateway
	builder   *gateway.RouteBuilder
	sni       *gateway.SNIListener
	revisions *gateway.RevisionStore
}

// proberFor builds the endpoint prober for a route. The command uses gateway.NewProberFor;
// tests give their own.
type proberFor func(gw *gateway.Gateway) (gateway.EndpointProber, error)

// wire builds every part of the gateway, with one declared set and one head source shared
// by the intake and the route builder (GC10c, GC12). It starts nothing: run starts it.
func wire(s settings, chain chainReads, prober proberFor, now func() time.Time) (*app, error) {
	gw, err := gateway.New(gateway.Config{
		Enabled:                true,
		ListenAddr:             s.routeAddr,
		AllowLoopbackEndpoints: s.dev,
		// The opening (Amendment 5, section 3) is signed with the transport key, and it names the account.
		GatewayAccount:   s.account,
		TransportKey:     s.transportKey,
		AllowedObservers: []string{gateway.SelfObserver},
		NoOwnAddresses:   true,
		Quorum:           1,
		Now:              now,
	})
	if err != nil {
		return nil, err
	}
	pr, err := prober(gw)
	if err != nil {
		return nil, err
	}
	records := gateway.LeaseRecordClient{
		HTTP:      &http.Client{Timeout: 5 * time.Second},
		Dev:       s.dev,
		Key:       s.transportKey,
		Account:   s.account,
		Genesis:   s.genesis,
		Mailboxes: s.mailboxes,
	}
	source := &gatewaychain.RouteSource{
		Chain:         chain,
		Records:       records,
		Genesis:       s.genesis,
		Now:           now,
		AllowLoopback: s.dev,
	}
	declared := gateway.NewDeclared() // one set: the intake records it, the route reads it (GC10c)
	joined, err := gateway.NewJoined(source, declared)
	if err != nil {
		return nil, err
	}
	builder, err := gateway.NewRouteBuilder(gw, joined, pr, gateway.Group{Consumer: s.consumer, Commitment: s.commitment}, gateway.DefaultRouteTTL, now)
	if err != nil {
		return nil, err
	}
	head, err := gateway.NewSharedHead(func(ctx context.Context) (string, uint64, error) {
		hash, err := chain.ReadHead(ctx)
		if err != nil {
			return "", 0, err
		}
		number, err := chain.HeaderNumberAt(ctx, hash)
		if err != nil {
			return "", 0, err
		}
		return hash, number, nil
	})
	if err != nil {
		return nil, err
	}
	builder.WithHead(head)
	revisions, err := gateway.OpenRevisionStore(s.revisionsFile, now)
	if err != nil {
		return nil, err
	}
	caller, err := gateway.NewIngressCaller(s.account, s.genesis, gatewaychain.Leases{Chain: chain}, revisions)
	if err != nil {
		_ = revisions.Close()
		return nil, err
	}
	// GC16: only the leases of the served group's consumer can be declared.
	caller.SetServedConsumer(s.consumer)
	intake, err := gateway.NewIntake(caller, declared, head.Read)
	if err != nil {
		_ = revisions.Close()
		return nil, err
	}
	ln, err := intake.Listen(s.intakeAddr)
	if err != nil {
		_ = revisions.Close()
		return nil, err
	}
	a := &app{intake: intake, intakeLn: ln, gw: gw, builder: builder, revisions: revisions}
	if s.sniAddr != "" {
		sni, err := gateway.NewSNIListener(gateway.SNIConfig{Enabled: true, ListenAddr: s.sniAddr})
		if err != nil {
			_ = revisions.Close()
			_ = ln.Close()
			return nil, err
		}
		if s.sniName != "" {
			if err := sni.SetRoute(s.sniName, gw); err != nil {
				_ = revisions.Close()
				_ = ln.Close()
				return nil, err
			}
		}
		a.sni = sni
	}
	return a, nil
}

// serve runs the app until ctx ends or one of its parts stops with an error.
func (a *app) serve(ctx context.Context, logger *slog.Logger) error {
	defer a.revisions.Close()
	errs := make(chan error, 4)
	go func() { errs <- a.intake.Serve(ctx, a.intakeLn) }()
	go func() { errs <- a.gw.Serve(ctx) }()
	go func() { errs <- a.builder.Run(ctx, gateway.DefaultRefreshInterval, randFloat) }()
	if a.sni != nil {
		go func() { errs <- a.sni.Serve(ctx) }()
	}
	logger.Info("gateway: started")
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
}
