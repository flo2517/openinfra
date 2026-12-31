package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/gatewaychain"
	"github.com/openinfra/network/internal/ownname"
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
	takeDownFile                            string
	// customerList is the customer list file (off by default). Each customer's intake is on the address in its line.
	customerList  string
	revisionsFile string
	// Own-domain intake (ADR-082 Amendment 1). Off by default: nothing listens for it and no
	// name opens. ownRecordCheck and ownCNAMECheck are the DNS lookups; nil opens nothing.
	ownDomain      bool
	ownAddr        string
	ownSuffix      string
	ownStateFile   string
	ownRecordCheck gateway.OwnRecordCheck
	ownCNAMECheck  gateway.OwnCNAMECheck
	// ownResolvers are the three resolvers of the checks; with them and no injected checks,
	// the checks are the resolvers'. ownStartBad and ownStartGood are the start check's names.
	ownResolvers []ownname.Querier
	ownStartBad  string
	ownStartGood string
	// ownPair turns on the pair request (POST /v2/pair). Off by default: a declaration with a mailbox
	// is then answered 404. ownGroupConsumer is the group's account: with the pair on, a lease of the
	// group can't carry an own name. The two are set together (checked in main and in wire).
	// The group account protects the operator's own group from the customer route; a customer's
	// account must never be given here, since its pairs would be refused.
	ownPair          bool
	ownGroupConsumer [32]byte
}

// app is one running gateway: the intake, the route, the builder and the optional SNI listener.
type app struct {
	// customers is the customer list in force (nil when --customer-list is off), with its file and its
	// builder and reserved addresses for the watch.
	customers        *customerIntakes
	customerPath     string
	customerBuild    func(gateway.CustomerEntry) (*gateway.CustomerIntake, error)
	customerReserved map[string]string
	intake           *gateway.Intake
	intakeLn         net.Listener
	gw               *gateway.Gateway
	builder          *gateway.RouteBuilder
	sni              *gateway.SNIListener
	// takeDown is the operator's list file, and takeDownList what it held at the start.
	takeDown     string
	takeDownList gateway.TakeDown
	revisions    *gateway.RevisionStore
	own          *gateway.OwnIntake
	ownLn        net.Listener
	ownTable     *ownname.Table
	// ownStart runs the resolvers' start check before the own-domain intake serves; a failure stops it.
	ownStart func(ctx context.Context) error
	// ownRoute is the own-domain gateway, its builder and its source; zero when the switch is off.
	ownRoute ownRoutes
}

// ownRoutes is the own-domain half of the app: its own gateway, builder and source.
type ownRoutes struct {
	gw      *gateway.Gateway
	builder *gateway.RouteBuilder
	src     *gatewaychain.OwnRouteSource
}

func containsLease(leases []uint64, l uint64) bool {
	for _, x := range leases {
		if x == l {
			return true
		}
	}
	return false
}

// proberFor builds the endpoint prober for a route. The command uses gateway.NewProberFor;
// tests give their own.
type proberFor func(gw *gateway.Gateway) (gateway.EndpointProber, error)

// wire builds every part of the gateway, with one declared set and one head source shared
// by the intake and the route builder (GC10c, GC12). It starts nothing: run starts it.
func wire(s settings, chain chainReads, prober proberFor, now func() time.Time) (*app, error) {
	// The take-down list is read before anything listens: a name taken down is not served while the
	// gateway starts, and a gateway that cannot read its list does not start.
	var takeDown gateway.TakeDown
	if s.takeDownFile != "" {
		if s.sniAddr == "" {
			return nil, errors.New("--take-down-file needs --sni-listen")
		}
		var err error
		if takeDown, err = gateway.ReadTakeDown(s.takeDownFile); err != nil {
			return nil, fmt.Errorf("--take-down-file: %w (an empty file takes nothing down)", err)
		}
	}
	for _, addr := range []string{s.intakeAddr, s.routeAddr, s.sniAddr, s.ownAddr} {
		if err := loopbackOnly(addr); err != nil {
			return nil, err
		}
	}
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
	var liveOwn *gateway.Gateway
	var sniCut *gateway.SNIListener
	var ownRoute ownRoutes
	builder, err := gateway.NewRouteBuilder(gw, joined, pr, gateway.Group{Consumer: s.consumer, Commitment: s.commitment}, gateway.DefaultRouteTTL, now)
	if err != nil {
		return nil, err
	}
	readHead := func(ctx context.Context) (string, uint64, error) {
		hash, err := chain.ReadHead(ctx)
		if err != nil {
			return "", 0, err
		}
		number, err := chain.HeaderNumberAt(ctx, hash)
		if err != nil {
			return "", 0, err
		}
		return hash, number, nil
	}
	head, err := gateway.NewSharedHead(readHead)
	if err != nil {
		return nil, err
	}
	builder.WithHead(head)
	var own *gateway.OwnIntake
	// The own-domain table asks the builder whether a lease's route is live (60 s, fail closed
	// until the first good refresh) and cuts a revoked lease's connections on the SNI listener.
	// Both are set once those exist; until then nothing is live and nothing is cut.
	ownTable := ownname.NewTable(4096, 64, 4096, s.ownSuffix,
		func(lease uint64) bool { return liveOwn != nil && containsLease(liveOwn.LiveLeases(), lease) },
		func(name string, lease uint64) {
			if sniCut != nil {
				sniCut.CutLease(name, lease)
			}
		})
	if s.ownPair && !s.ownDomain {
		return nil, errors.New("--own-pair needs --own-domain")
	}
	if s.ownDomain && s.ownSuffix == "" {
		return nil, errors.New("--own-domain needs --own-suffix: the suffix the gateway serves own names under")
	}
	if s.ownPair != (s.ownGroupConsumer != [32]byte{}) {
		return nil, errors.New("--own-pair and --own-group-consumer go together: set both or neither")
	}
	if s.ownDomain {
		if s.ownAddr == "" {
			return nil, errors.New("--own-domain needs --own-addr")
		}
		if s.ownRecordCheck == nil && len(s.ownResolvers) == ownname.Resolvers {
			s.ownRecordCheck = ownRecordCheck(s.ownResolvers)
			s.ownCNAMECheck = ownCNAMECheck(s.ownResolvers)
		}
		own, err = gateway.NewOwnIntake(gateway.OwnIntakeConfig{
			Enabled:       true,
			PairEnabled:   s.ownPair,
			GroupConsumer: s.ownGroupConsumer,
			Gateway:       s.account,
			OwnGenesis:    s.genesis,
			Leases:        gatewaychain.Leases{Chain: chain},
			Head:          readHead,
			PresentKey:    gatewaychain.OwnPresentKey(chain),
			Served:        func(lease uint64) bool { return liveOwn != nil && containsLease(liveOwn.LiveLeases(), lease) },
			RecordCheck:   s.ownRecordCheck,
			CNAMECheck:    s.ownCNAMECheck,
			// No live check is wired yet, so the table serves nothing (fail closed).
			Table: ownTable,
			// A clear answer that the lease is over drops the route and closes its names (DN29).
			LeaseOver: builder.LeaseOver,
			LeasePort: gatewaychain.LeasePorts{Chain: chain, Records: records, Genesis: s.genesis, Now: now, AllowLoopback: s.dev}.Port,
			StatePath: s.ownStateFile,
			Now:       now,
		})
		if err != nil {
			return nil, err
		}
		builder.WithLeaseEnd(func(lease uint64) { own.LeaseEnded(lease) })
		// The own-domain leases have their own gateway and builder (ADR-082 Amendment 1): the
		// group's refresh, its budget and its routes are not shared with them.
		ownGW, err := gateway.New(gateway.Config{
			Enabled:                true,
			ListenAddr:             s.routeAddr,
			AllowLoopbackEndpoints: s.dev,
			GatewayAccount:         s.account,
			TransportKey:           s.transportKey,
			AllowedObservers:       []string{gateway.SelfObserver},
			NoOwnAddresses:         true,
			Quorum:                 1,
			Now:                    now,
		})
		if err != nil {
			return nil, err
		}
		ownPr, err := prober(ownGW)
		if err != nil {
			return nil, err
		}
		ownSrc := &gatewaychain.OwnRouteSource{Base: source, Want: func() map[uint64][32]byte {
			out := map[uint64][32]byte{}
			for l, acct := range ownTable.LeaseAccounts() {
				var k [32]byte
				b, err := hex.DecodeString(acct)
				if err != nil || len(b) != 32 {
					continue
				}
				copy(k[:], b)
				out[l] = k
			}
			return out
		}}
		ownBuilder, err := gateway.NewRouteBuilder(ownGW, ownSrc, ownPr, gateway.Group{}, gateway.DefaultRouteTTL, now)
		if err != nil {
			return nil, err
		}
		ownBuilder.WithHead(head)
		ownBuilder.WithLeaseEnd(func(lease uint64) { own.LeaseEnded(lease) })
		liveOwn = ownGW
		ownRoute = ownRoutes{gw: ownGW, builder: ownBuilder, src: ownSrc}
	}
	revisions, err := gateway.OpenRevisionStore(s.revisionsFile, now)
	if err != nil {
		return nil, err
	}
	caller, err := gateway.NewIngressCaller(s.account, s.genesis, gatewaychain.Leases{Chain: chain}, revisions, gatewaychain.OwnPresentKey(chain))
	if err != nil {
		_ = revisions.Close()
		return nil, err
	}
	// GC16: only the leases of the served group's consumer can be declared.
	caller.SetServedConsumer(s.consumer)
	// The customer list (off by default): each customer gets its own intake on its own loopback address.
	var customers *customerIntakes
	var customerBuild func(gateway.CustomerEntry) (*gateway.CustomerIntake, error)
	reserved := map[string]string{"--intake": s.intakeAddr, "--listen": s.routeAddr, "--sni-listen": s.sniAddr, "--own-addr": s.ownAddr}
	if s.customerList != "" {
		if s.ownDomain {
			_ = revisions.Close()
			return nil, errors.New("--customer-list and --own-domain do not go together yet: a removal could not end the own-domain names")
		}
		if s.sniAddr == "" {
			_ = revisions.Close()
			return nil, errors.New("--customer-list needs --sni-listen")
		}
		list, err := gateway.ReadCustomerList(s.customerList)
		if err != nil {
			_ = revisions.Close()
			return nil, fmt.Errorf("--customer-list: %w (a list that is missing or wrong stops the start)", err)
		}
		readShare, err := gateway.NewReadShare(customerReadsTotal, customerReadsEach)
		if err != nil {
			_ = revisions.Close()
			return nil, err
		}
		customerBuild = func(e gateway.CustomerEntry) (*gateway.CustomerIntake, error) {
			return gateway.NewCustomerIntake(e.Account, s.account, s.genesis, gatewaychain.Leases{Chain: chain}, revisions, gatewaychain.OwnPresentKey(chain), head, readShare)
		}
		customers, err = newCustomerIntakes(s.consumer, list, reserved, customerBuild)
		if err != nil {
			_ = revisions.Close()
			return nil, fmt.Errorf("--customer-list: %w", err)
		}
		// Each customer's route: its own gateway, prober and builder over its own declarations, grouped
		// by the customer's account and commitment (the group's source is shared; its reads are not).
		customers.route = func(ctx context.Context, slot *customerSlot) (*customerRoute, error) {
			cgw, err := gateway.New(gateway.Config{
				Enabled:                true,
				ListenAddr:             s.routeAddr,
				AllowLoopbackEndpoints: s.dev,
				GatewayAccount:         s.account,
				TransportKey:           s.transportKey,
				AllowedObservers:       []string{gateway.SelfObserver},
				NoOwnAddresses:         true,
				Quorum:                 1,
				Now:                    now,
			})
			if err != nil {
				return nil, err
			}
			cpr, err := prober(cgw)
			if err != nil {
				return nil, err
			}
			joined, err := gateway.NewJoined(source, slot.intake.Declared)
			if err != nil {
				return nil, err
			}
			b, err := gateway.NewRouteBuilder(cgw, joined, cpr, gateway.Group{Consumer: slot.entry.Account, Commitment: slot.entry.Commitment}, gateway.DefaultRouteTTL, now)
			if err != nil {
				return nil, err
			}
			b.WithHead(head)
			return startCustomerRoute(ctx, cgw, b), nil
		}
	}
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
	a := &app{intake: intake, intakeLn: ln, gw: gw, builder: builder, revisions: revisions, own: own, ownTable: ownTable, ownRoute: ownRoute}
	a.customers, a.customerPath, a.customerBuild, a.customerReserved = customers, s.customerList, customerBuild, reserved
	if own != nil && len(s.ownResolvers) == ownname.Resolvers {
		a.ownStart = func(ctx context.Context) error {
			return ownname.StartCheck(ctx, s.ownResolvers, s.ownStartBad, s.ownStartGood)
		}
	}
	if own != nil {
		oln, err := net.Listen("tcp", s.ownAddr)
		if err != nil {
			_ = revisions.Close()
			_ = ln.Close()
			return nil, err
		}
		a.ownLn = oln
	}
	if s.sniAddr != "" {
		customerIntakes := 0
		if s.customerList != "" {
			customerIntakes = gateway.MaxCustomers
		}
		sni, err := gateway.NewSNIListener(gateway.SNIConfig{Enabled: true, ListenAddr: s.sniAddr, OtherConns: gw.MaxConns(), CustomerIntakes: customerIntakes, Mailboxes: len(s.mailboxes)})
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
		if s.ownDomain {
			// Own names are served only through this listener (ADR-082 Amendment 1).
			if err := sni.SetOwnRoutes(ownSNISource{table: ownTable, intake: own, src: ownRoute.src}, ownRoute.gw); err != nil {
				_ = revisions.Close()
				_ = ln.Close()
				return nil, err
			}
		}
		sni.SetGroupAccount(s.consumer)
		sni.SetTakeDown(takeDown)
		sniCut = sni
		a.sni = sni
		a.takeDown, a.takeDownList = s.takeDownFile, takeDown
	} else if s.ownDomain {
		_ = revisions.Close()
		_ = ln.Close()
		return nil, errors.New("--own-domain needs --sni-listen: own names are served only through the SNI listener")
	}
	return a, nil
}

// serve runs the app until ctx ends or one of its parts stops with an error.
// ownStartRetry is how long the own-domain intake waits before the start check runs again (DN51).
const ownStartRetry = 30 * time.Second

// ownGate runs the own-domain start check in the background and calls begin once it passes (DN51).
// A failing check never stops the rest of the gateway: the own-domain intake waits and tries again.
func ownGate(ctx context.Context, logger *slog.Logger, start func(context.Context) error, retry time.Duration, begin func()) {
	go func() {
		for {
			err := start(ctx)
			if err == nil {
				begin()
				return
			}
			logger.Error("gateway: own-domain checks did not start; the own-domain intake waits and tries again", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(retry):
			}
		}
	}()
}

func (a *app) serve(ctx context.Context, logger *slog.Logger) error {
	defer a.revisions.Close()
	startOwn := func() {
		go func() {
			if err := a.own.Serve(ctx, a.ownLn); err != nil && !errors.Is(err, context.Canceled) {
				logger.Error("gateway: own-domain intake stopped", "error", err)
			}
		}()
		go a.own.Run(ctx)
	}
	if a.own != nil && a.ownStart != nil {
		ownGate(ctx, logger, a.ownStart, ownStartRetry, startOwn)
	}
	errs := make(chan error, 6)
	go func() { errs <- a.intake.Serve(ctx, a.intakeLn) }()
	go func() { errs <- a.gw.Serve(ctx) }()
	go func() { errs <- a.builder.Run(ctx, gateway.DefaultRefreshInterval, randFloat) }()
	if a.own != nil && a.ownStart == nil {
		startOwn()
	}
	if a.sni != nil {
		go func() { errs <- a.sni.Serve(ctx) }()
		if a.customers != nil {
			logf := func(format string, args ...any) { logger.Info(fmt.Sprintf(format, args...)) }
			if err := a.customers.startAll(ctx, logf); err != nil {
				return err
			}
			a.customers.serveNames(a.sni, logf)
			go a.customers.watch(ctx, a.customerPath, a.sni, a.customerReserved, 30*time.Second, a.customerBuild, logf)
		}
		if a.takeDown != "" {
			logger.Info("gateway: the take-down list is in force", "names", len(a.takeDownList.Names), "accounts", len(a.takeDownList.Accounts))
			go gateway.WatchTakeDown(ctx, a.sni, a.takeDown, a.takeDownList, 30*time.Second, func(format string, args ...any) {
				logger.Info(fmt.Sprintf(format, args...))
			})
		}
	}
	if a.ownRoute.builder != nil {
		go func() { errs <- a.ownRoute.builder.Run(ctx, gateway.DefaultRefreshInterval, randFloat) }()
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

// ownSNISource is what the SNI listener reads for an own-domain name: the live proven leases
// of the table, and the declaration of the name on a lease from the intake.
type ownSNISource struct {
	table  *ownname.Table
	intake *gateway.OwnIntake
	src    *gatewaychain.OwnRouteSource
}

func (o ownSNISource) ServeAll(name string) []uint64 { return o.table.ServeAll(name) }

func (o ownSNISource) OwnDeclaration(name string, lease uint64) ([32]byte, uint16, uint64, bool) {
	return o.intake.OwnDeclaration(name, lease)
}

func (o ownSNISource) HeadNumber() uint64 { return o.src.LastNumber() }

func (o ownSNISource) OwnAccount(name string, lease uint64) ([32]byte, bool) {
	return o.intake.OwnAccount(name, lease)
}

func (o ownSNISource) PreviousDigest(name string, lease uint64) ([32]byte, uint64, bool) {
	return o.intake.PreviousDigest(name, lease)
}
