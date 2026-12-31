package gateway

// The SNI listener (ADR-069, GW5 slice 2). It reads the TLS server name from a
// ClientHello, looks the exact name up, and passes the connection's bytes through
// to a replica of that route without decrypting them. Off by default, loopback
// only: a non-loopback address is refused in code.
//
// Hello phase (SN2): connections that have not finished their hello are capped in
// total and per source, and each has one absolute deadline (SN1). The next
// deadline is set as soon as the hello is read.
//
// An unknown name and a malformed hello get the same answer: the connection is
// closed with nothing sent and nothing logged. The name and the bytes are never
// logged here.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// openFilesMargin is the descriptors kept for the logs, the state files and the chain client.
const openFilesMargin = 64

// SNIConfig configures the listener. Zero values take the defaults.
type SNIConfig struct {
	// Enabled must be true for Serve to run.
	Enabled bool
	// ListenAddr must be a loopback host:port.
	ListenAddr string
	// HelloTimeout bounds the ClientHello read. Zero means five seconds.
	HelloTimeout time.Duration
	// MaxHellos bounds connections that have not finished their hello, in total
	// and per source (SN2, SN5). Zero means 128 and 4: sixteen sources can hold at
	// most 64 of the 128 slots, so they cannot keep every hello slot busy.
	MaxHellos, MaxHellosPerSource int
	// MaxHellosPerWide bounds connections that have not finished their hello from one IPv6 /48, so
	// many /64s of one site cannot take the hello slots. Zero means 16.
	MaxHellosPerWide int
	// MaxConns bounds live connections in total and per source. Zero means 256 and 16.
	MaxConns, MaxConnsPerSource int
	// OtherConns is how many proxied connections the other listeners of this process may hold
	// (Gateway.MaxConns): they count in the open-file limit too.
	OtherConns int
	// CustomerIntakes is how many customers' intakes this process may run (MaxCustomers with a customer
	// list): their connections and listeners count in the open-file limit too.
	CustomerIntakes int
	// Mailboxes is how many mailboxes each customer's route reads its records from: those reads and the
	// route's proofs count in the open-file limit too.
	Mailboxes int
	// MaxConnsPerName bounds live connections to one name. Zero means 64.
	MaxConnsPerName int
	// MaxConnsPerCustomer bounds live connections of one customer over all its names: the names
	// set for it, and its own-domain names. Zero means a quarter of MaxConns. It must stay below
	// MaxConns, so one customer cannot fill the listener.
	MaxConnsPerCustomer int
	// MaxNewPerSecondPerCustomer bounds the new connections of one customer a second, over all its
	// names. Zero means a quarter of MaxNewPerSecond; at or above it is refused at start.
	MaxNewPerSecondPerCustomer int
	// MaxNewPerSecond bounds connections admitted per second in total, for every name of the
	// listener; MaxNewPerSecondPerSource per source (an IPv4 address or an IPv6 /64), and
	// MaxNewPerSecondPerWidePrefix per IPv6 /48. Zero means 500, 10 and 40. The total is far
	// above one source's share, so a few sources cannot use it up and shut the others out.
	MaxNewPerSecond, MaxNewPerSecondPerSource, MaxNewPerSecondPerWidePrefix int
	// MaxConnsPerWidePrefix bounds live connections per IPv6 /48. Zero means 64.
	MaxConnsPerWidePrefix int
}

// Lifetime, idle and dial policy come from each route's Gateway configuration, so
// a route keeps one set of limits whether it is reached by name or not.

var (
	// ErrGatewayNotBuilt is returned for a route whose gateway did not come from New (SN6).
	ErrGatewayNotBuilt = errors.New("the route's gateway must be built by New")
	// ErrListenerStopped is returned by a second Serve on a listener that has stopped.
	ErrListenerStopped = errors.New("the SNI listener has stopped and cannot serve again")
	// ErrOpenFileLimit: the process may not hold every connection its listeners admit.
	ErrOpenFileLimit = errors.New("the open-file limit is too low for the listener")
	// ErrAlreadyServing is returned by a second Serve while the first is running.
	ErrAlreadyServing = errors.New("the SNI listener is already serving")
)

// defaultSNIMaxLifetime caps a connection until its route is known. It matches
// the gateway default.
const defaultSNIMaxLifetime = 15 * time.Minute

type sniRoute struct {
	gw    *Gateway
	conns map[*sniConn]struct{}
	// owned marks a name served for one customer (SetRouteFor); owner is that customer.
	owned bool
	owner [32]byte
	// own marks a route made for an own-domain name: its targets are the name's
	// proven leases, chosen per connection, and the route is dropped when idle.
	own bool
}

type sniConn struct {
	src    string
	rt     *sniRoute
	client net.Conn
	// backend, closed, lease and leased are guarded by SNIListener.mu. lease is set
	// before the dial, so a cut of that lease can close the connection at once.
	backend net.Conn
	closed  bool
	// counted says the connection is in the count of customer (liveByCustomer). customer is read
	// when the connection is admitted and does not change; account below follows the lease.
	counted  bool
	customer [32]byte
	lease    uint64
	leased   bool
	// account is the customer the connection is served for; known says whether it was read. Set
	// with the route on a plain name, with the lease on an own name. Guarded by SNIListener.mu.
	account [32]byte
	known   bool
}

// OwnRoutes gives the live own-domain leases of a name, proven and not revoked,
// in order. The own-domain table implements it. An empty answer refuses the name.
type OwnRoutes interface {
	ServeAll(name string) []uint64
	// OwnDeclaration is the declaration digest, declared port and expiry block of an open name
	// on a lease.
	OwnDeclaration(name string, lease uint64) ([32]byte, uint16, uint64, bool)
	// HeadNumber is the finalized block of the last good refresh.
	HeadNumber() uint64
	// PreviousDigest is the digest a renewal replaced on a lease, with its expiry block, while it
	// is still valid. The listener dials once more with it when the Agent refuses the present one.
	PreviousDigest(name string, lease uint64) ([32]byte, uint64, bool)
	// OwnAccount is the customer whose declaration put a name on a lease.
	OwnAccount(name string, lease uint64) ([32]byte, bool)
}

// SNIListener routes connections by exact server name.
type SNIListener struct {
	cfg    SNIConfig
	panics panicLog

	mu        sync.Mutex
	routes    map[string]*sniRoute
	ln        net.Listener
	stopped   bool
	live      int
	liveBySrc map[string]int
	// liveByCustomer counts live connections per customer over all its names.
	liveByCustomer map[[32]byte]int
	// customerNew counts new connections per customer a second; nowFn is the clock (tests set it).
	customerNew  map[string]*sniWindow
	nowFn        func() time.Time
	hellos       int
	hellosBySrc  map[string]int
	hellosByWide map[string]int
	liveByWide   map[string]int
	// srcNew, wideNew and totalNew count new connections per second.
	srcNew   map[string]*sniWindow
	wideNew  map[string]*sniWindow
	totalNew sniWindow
	helloQ   []*helloSlot // unfinished hellos, oldest first
	serving  bool
	own      OwnRoutes // nil: no own-domain names
	ownGW    *Gateway  // the group gateway that holds the own targets
	// denied is what the operator has taken down: no connection is admitted for it.
	denied TakeDown
	// group is the customer of the plain routes; zero means not said.
	group [32]byte
}

// helloSlot is one connection that has not finished its hello.
type helloSlot struct {
	src    string
	client net.Conn
	done   bool // released, or evicted by a newer hello
}

// NewSNIListener validates the configuration. It does not listen.
func NewSNIListener(cfg SNIConfig) (*SNIListener, error) {
	if cfg.HelloTimeout == 0 {
		cfg.HelloTimeout = 5 * time.Second
	}
	if cfg.MaxHellos == 0 {
		cfg.MaxHellos = 128
	}
	if cfg.MaxHellosPerSource == 0 {
		cfg.MaxHellosPerSource = 4
	}
	if cfg.MaxHellosPerWide == 0 {
		cfg.MaxHellosPerWide = 16
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxConnsPerSource == 0 {
		cfg.MaxConnsPerSource = 16
	}
	if cfg.MaxConnsPerName == 0 {
		cfg.MaxConnsPerName = 64
	}
	if cfg.MaxConnsPerCustomer == 0 {
		cfg.MaxConnsPerCustomer = max(1, cfg.MaxConns/4)
	} else if cfg.MaxConnsPerCustomer >= cfg.MaxConns {
		return nil, ErrCustomerFillsListener
	}
	if cfg.MaxNewPerSecond == 0 {
		cfg.MaxNewPerSecond = 500
	}
	if cfg.MaxNewPerSecondPerSource == 0 {
		cfg.MaxNewPerSecondPerSource = 10
	}
	if cfg.MaxNewPerSecondPerCustomer == 0 {
		cfg.MaxNewPerSecondPerCustomer = max(1, cfg.MaxNewPerSecond/4)
	} else if cfg.MaxNewPerSecondPerCustomer >= cfg.MaxNewPerSecond {
		return nil, ErrCustomerFillsListener
	}
	if cfg.MaxNewPerSecondPerWidePrefix == 0 {
		cfg.MaxNewPerSecondPerWidePrefix = 40
	}
	if cfg.MaxConnsPerWidePrefix == 0 {
		cfg.MaxConnsPerWidePrefix = 64
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, ErrNotLoopback
	}
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return nil, fmt.Errorf("the open-file limit cannot be read: %w", err)
	}
	if err := checkOpenFiles(rl.Cur, cfg); err != nil {
		return nil, err
	}
	return &SNIListener{
		cfg:            cfg,
		panics:         panicLog{lines: newRefusalLog(nil)},
		routes:         map[string]*sniRoute{},
		liveBySrc:      map[string]int{},
		hellosBySrc:    map[string]int{},
		hellosByWide:   map[string]int{},
		liveByCustomer: map[[32]byte]int{},
		customerNew:    map[string]*sniWindow{},
		nowFn:          time.Now,
		liveByWide:     map[string]int{},
		srcNew:         map[string]*sniWindow{},
		wideNew:        map[string]*sniWindow{},
	}, nil
}

// checkOpenFiles refuses a process whose open-file limit cannot hold every live connection
// (client and backend) of all its listeners, every hello in flight and every connection of its
// intakes, with a margin.
func checkOpenFiles(limit uint64, cfg SNIConfig) error {
	conns := cfg.MaxConns + cfg.OtherConns
	intakes := intakeListeners*intakeMaxConns + cfg.CustomerIntakes*(customerMaxConns+1+customerRouteConns(cfg.Mailboxes))
	need := uint64(2*conns + cfg.MaxHellos + intakes + openFilesMargin)
	if limit < need {
		return fmt.Errorf("%w: the limit is %d, the gateway needs %d (2 x %d connections + %d hellos + %d on the intakes and customers' routes + %d)",
			ErrOpenFileLimit, limit, need, conns, cfg.MaxHellos, intakes, openFilesMargin)
	}
	return nil
}

// SetOwnRoutes serves own-domain names: a name with a live proven lease gets a
// route on gw, which must hold the own targets. Without it, own names are refused.
func (l *SNIListener) SetOwnRoutes(src OwnRoutes, gw *Gateway) error {
	if src == nil || gw == nil || !gw.fromNew {
		return ErrGatewayNotBuilt
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.own = src
	l.ownGW = gw
	return nil
}

// CutLease closes the live connections of a name that use one lease, at once, both
// ends. It returns how many it closed. A name with no lease left is dropped when
// its last connection ends.
func (l *SNIListener) CutLease(name string, lease uint64) int {
	l.mu.Lock()
	rt := l.routes[name]
	if rt == nil {
		l.mu.Unlock()
		return 0
	}
	var conns []*sniConn
	for sc := range rt.conns {
		if sc.leased && sc.lease == lease {
			sc.closed = true
			conns = append(conns, sc)
		}
	}
	l.mu.Unlock()
	for _, sc := range conns {
		l.closeConn(sc)
	}
	return len(conns)
}

// SetRoute sends connections for an exact name to gw. The name must be a plain
// lower-case DNS name, and gw must come from New, which sets its limits (SN6).
// Setting an existing name changes its replicas without closing its live
// connections. Routing by name also tells a routed name from an unrouted one by
// the answer: a routed name gets a reply, an unrouted one a close (SN7).
func (l *SNIListener) SetRoute(name string, gw *Gateway) error {
	if gw == nil || !gw.fromNew {
		return ErrGatewayNotBuilt
	}
	if !plainHostName([]byte(name)) {
		return ErrHostNameRefused
	}
	if l.provenElsewhere(name) {
		return ErrNameOwned
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if rt, ok := l.routes[name]; ok {
		if rt.owned || rt.own {
			return ErrNameOwned
		}
		rt.gw = gw
		return nil
	}
	l.routes[name] = &sniRoute{gw: gw, conns: map[*sniConn]struct{}{}}
	return nil
}

// ErrNameOwned: the name is served for a customer, and only that customer's SetRouteFor may change it.
var ErrNameOwned = errors.New("the name is served for another customer")

// ErrCustomerFillsListener: the limit per customer leaves no place for a second one.
var ErrCustomerFillsListener = errors.New("the limit per customer must be below the listener's total")

// provenElsewhere says whether a customer has proved the name as its own domain: no route set by
// the operator may take it. The table is read outside the listener's lock.
func (l *SNIListener) provenElsewhere(name string) bool {
	return len(l.ownCandidates(name)) != 0
}

// ErrNoCustomer: a route for a name must name the customer it serves.
var ErrNoCustomer = errors.New("a route must name its customer")

// SetRouteFor serves name for one customer. While the name is served, a second customer is refused
// and the first keeps it; the same customer may set a new gateway. To move a name to another customer,
// RemoveRoute it first: that closes its live connections.
func (l *SNIListener) SetRouteFor(name string, account [32]byte, gw *Gateway) error {
	if account == ([32]byte{}) {
		return ErrNoCustomer
	}
	if gw == nil || !gw.fromNew {
		return ErrGatewayNotBuilt
	}
	if !plainHostName([]byte(name)) {
		return ErrHostNameRefused
	}
	if l.provenElsewhere(name) {
		return ErrNameOwned
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if rt, ok := l.routes[name]; ok {
		if !rt.owned || rt.owner != account {
			return ErrNameOwned
		}
		rt.gw = gw
		return nil
	}
	l.routes[name] = &sniRoute{gw: gw, conns: map[*sniConn]struct{}{}, owned: true, owner: account}
	return nil
}

// RemoveRoute withdraws a name and closes its live connections at once, both
// ends, so the withdrawal takes effect without waiting for an idle timeout. It
// returns how many connections it closed.
func (l *SNIListener) RemoveRoute(name string) int {
	l.mu.Lock()
	rt, ok := l.routes[name]
	if !ok {
		l.mu.Unlock()
		return 0
	}
	delete(l.routes, name)
	conns := make([]*sniConn, 0, len(rt.conns))
	for sc := range rt.conns {
		sc.closed = true
		conns = append(conns, sc)
	}
	l.mu.Unlock()
	for _, sc := range conns {
		l.closeConn(sc)
	}
	return len(conns)
}

// closeConn closes both ends of a connection. Callers hold no lock.
func (l *SNIListener) closeConn(sc *sniConn) {
	_ = sc.client.Close()
	l.mu.Lock()
	b := sc.backend
	l.mu.Unlock()
	if b != nil {
		_ = b.Close()
	}
}

// Addr returns the listening address, or nil before Serve listens.
func (l *SNIListener) Addr() net.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ln == nil {
		return nil
	}
	return l.ln.Addr()
}

// Serve listens and routes until ctx is cancelled. On return it closes every
// live connection.
func (l *SNIListener) Serve(ctx context.Context) error {
	if !l.cfg.Enabled {
		return ErrDisabled
	}
	l.mu.Lock()
	if l.stopped {
		l.mu.Unlock()
		return ErrListenerStopped
	}
	if l.serving {
		l.mu.Unlock()
		return ErrAlreadyServing
	}
	l.serving = true
	l.mu.Unlock()
	ln, err := net.Listen("tcp", l.cfg.ListenAddr)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.ln = ln
	l.mu.Unlock()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		l.stop()
	}()
	defer l.stop()

	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			time.Sleep(backoff)
			if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			continue
		}
		backoff = 5 * time.Millisecond
		if !l.admitNew(sourceKey(conn.RemoteAddr().String()), time.Now()) {
			_ = conn.Close() // refused before a byte is read
			continue
		}
		go l.handleSafely(conn)
	}
}

// stop refuses every new connection and closes every live one. It is idempotent.
func (l *SNIListener) stop() {
	l.mu.Lock()
	l.stopped = true
	var conns []*sniConn
	for _, rt := range l.routes {
		for sc := range rt.conns {
			sc.closed = true
			conns = append(conns, sc)
		}
	}
	l.mu.Unlock()
	for _, sc := range conns {
		l.closeConn(sc)
	}
}

// admitHello reserves a hello slot for a source. When the source's share or the
// total is full, the oldest unfinished hello is dropped to make room, so a newcomer
// is not refused while a stalled client holds a slot (SN5). The dropped client is
// closed after the lock is released.
func (l *SNIListener) admitHello(src string, client net.Conn) (*helloSlot, bool) {
	var evicted []*helloSlot
	wide := wideKey(src)
	l.mu.Lock()
	if l.hellosBySrc[src] >= l.cfg.MaxHellosPerSource {
		if v := l.oldestHello(src); v != nil {
			l.dropHello(v)
			evicted = append(evicted, v)
		}
	}
	if l.hellosByWide[wide] >= l.cfg.MaxHellosPerWide {
		if v := l.oldestHelloWide(wide); v != nil {
			l.dropHello(v)
			evicted = append(evicted, v)
		}
	}
	if l.hellos >= l.cfg.MaxHellos {
		if v := l.oldestHello(""); v != nil {
			l.dropHello(v)
			evicted = append(evicted, v)
		}
	}
	slot := &helloSlot{src: src, client: client}
	l.helloQ = append(l.helloQ, slot)
	l.hellos++
	l.hellosBySrc[src]++
	l.hellosByWide[wide]++
	l.mu.Unlock()
	for _, v := range evicted {
		_ = v.client.Close()
	}
	return slot, true
}

// oldestHello returns the oldest unfinished hello, of one source, or of any source
// when src is empty. Callers hold l.mu.
func (l *SNIListener) oldestHello(src string) *helloSlot {
	for _, h := range l.helloQ {
		if src == "" || h.src == src {
			return h
		}
	}
	return nil
}

// oldestHelloWide returns the oldest unfinished hello from one IPv6 /48 (or one IPv4 address). Callers
// hold l.mu.
func (l *SNIListener) oldestHelloWide(wide string) *helloSlot {
	for _, h := range l.helloQ {
		if wideKey(h.src) == wide {
			return h
		}
	}
	return nil
}

// dropHello removes an unfinished hello from the queue and its counts. Callers hold l.mu.
func (l *SNIListener) dropHello(h *helloSlot) {
	for i, q := range l.helloQ {
		if q == h {
			l.helloQ = append(l.helloQ[:i], l.helloQ[i+1:]...)
			break
		}
	}
	h.done = true
	l.hellos--
	if l.hellosBySrc[h.src]--; l.hellosBySrc[h.src] == 0 {
		delete(l.hellosBySrc, h.src)
	}
	wide := wideKey(h.src)
	if l.hellosByWide[wide]--; l.hellosByWide[wide] == 0 {
		delete(l.hellosByWide, wide)
	}
}

// releaseHello ends a hello, whether it finished or was dropped. A dropped slot was
// already removed, so releasing it again changes nothing.
func (l *SNIListener) releaseHello(h *helloSlot) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !h.done {
		l.dropHello(h)
	}
}

// admitRoute looks up the name and reserves a live connection on its route, all
// under one lock (SN4). A withdrawn name, a stopped listener, or a full cap
// refuses the connection, so a connection cannot join a route after its
// withdrawal has begun.
func (l *SNIListener) admitRoute(name, src string, client net.Conn) (*sniConn, *Gateway, bool) {
	l.mu.Lock()
	own, ownGW := l.own, l.ownGW
	held := l.routes[name]
	plain := held != nil && !held.own
	l.mu.Unlock()
	// The own-domain table is read outside the listener's lock (its callbacks take it). A name's
	// proven leases are one customer's. One whose account cannot be read counts with the others like it.
	var ownCustomer [32]byte
	if !plain && own != nil {
		leases := own.ServeAll(name)
		if len(leases) == 0 {
			return nil, nil, false
		}
		ownCustomer, _ = own.OwnAccount(name, leases[0])
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return nil, nil, false
	}
	if l.denied.name(name) {
		return nil, nil, false
	}
	rt := l.routes[name]
	if rt == nil {
		if own == nil || ownGW == nil || plain {
			return nil, nil, false
		}
		rt = &sniRoute{gw: ownGW, conns: map[*sniConn]struct{}{}, own: true}
		l.routes[name] = rt
	}
	sc := &sniConn{src: src, rt: rt, client: client, counted: true, customer: ownCustomer}
	if !rt.own {
		sc.account, sc.known = l.group, l.group != [32]byte{}
		if rt.owned {
			sc.account, sc.known = rt.owner, true
		}
		if l.denied.account(sc.account, sc.known) {
			return nil, nil, false
		}
		sc.counted, sc.customer = sc.known, sc.account
	}
	if sc.counted && countIn(l.customerNew, string(sc.customer[:]), l.nowFn()) > l.cfg.MaxNewPerSecondPerCustomer {
		return nil, nil, false
	}
	if sc.counted && l.liveByCustomer[sc.customer] >= l.cfg.MaxConnsPerCustomer {
		return nil, nil, false
	}
	if l.live >= l.cfg.MaxConns || l.liveBySrc[src] >= l.cfg.MaxConnsPerSource ||
		l.liveByWide[wideKey(src)] >= l.cfg.MaxConnsPerWidePrefix {
		return nil, nil, false
	}
	// One name cannot take every connection of the listener: its live connections are capped too.
	if len(rt.conns) >= l.cfg.MaxConnsPerName {
		return nil, nil, false
	}
	l.live++
	l.liveBySrc[src]++
	if sc.counted {
		l.liveByCustomer[sc.customer]++
	}
	l.liveByWide[wideKey(src)]++
	rt.conns[sc] = struct{}{}
	return sc, rt.gw, true
}

func (l *SNIListener) release(sc *sniConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(sc.rt.conns, sc)
	if sc.rt.own && len(sc.rt.conns) == 0 {
		for name, rt := range l.routes {
			if rt == sc.rt {
				delete(l.routes, name)
			}
		}
	}
	l.live--
	if l.liveBySrc[sc.src]--; l.liveBySrc[sc.src] == 0 {
		delete(l.liveBySrc, sc.src)
	}
	if sc.counted {
		sc.counted = false
		if l.liveByCustomer[sc.customer]--; l.liveByCustomer[sc.customer] == 0 {
			delete(l.liveByCustomer, sc.customer)
		}
	}
	wide := wideKey(sc.src)
	if l.liveByWide[wide]--; l.liveByWide[wide] == 0 {
		delete(l.liveByWide, wide)
	}
}

// attach records the backend unless the route was withdrawn during the dial.
func (l *SNIListener) attach(sc *sniConn, backend net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if sc.closed {
		return false
	}
	sc.backend = backend
	return true
}

// handleSafely runs one connection. A panic in it ends that connection only.
func (l *SNIListener) handleSafely(client net.Conn) {
	defer l.panics.contain(client)
	l.handle(client)
}

// Panics counts the panics contained since the listener was built.
func (l *SNIListener) Panics() uint64 { return l.panics.count.Load() }

func (l *SNIListener) handle(client net.Conn) {
	defer client.Close()
	src := sourceKey(client.RemoteAddr().String())
	slot, ok := l.admitHello(src, client)
	if !ok {
		return
	}
	defer l.releaseHello(slot) // also when reading the hello panics; a second release does nothing
	name, raw, err := ReadServerName(client, time.Now().Add(l.cfg.HelloTimeout))
	l.releaseHello(slot)
	if err != nil {
		return // same answer as an unknown name: nothing sent, nothing logged
	}
	// SN1: the read deadline is replaced at once, so no connection runs without one.
	// It is an absolute cap on the connection's life; idle and lifetime limits of
	// the route are then enforced by the splice.
	_ = client.SetReadDeadline(time.Now().Add(defaultSNIMaxLifetime))
	sc, gw, ok := l.admitRoute(name, src, client)
	if !ok {
		return // unknown, withdrawn, stopped or over a cap: silent, like a malformed hello
	}
	defer l.release(sc)
	_ = client.SetReadDeadline(time.Now().Add(gw.cfg.MaxLifetime))

	own, err := buildOwn(gw.cfg, readInterfaces)
	if err != nil {
		return
	}
	dialer := net.Dialer{Timeout: gw.cfg.DialTimeout, Control: dialControl(gw.cfg.AllowLoopbackEndpoints, own)}
	// An own name may have several leases. When one refuses the opening, or no longer serves the
	// name, the next lease is tried, so one lease cannot cut a visitor off from the others.
	var cands []uint64
	if sc.rt.own {
		cands = l.ownCandidates(name)
	}
	// Every lease a visitor tries shares one total budget, so two silent leases cost one
	// budget, not one budget per lease.
	dialer.Deadline = time.Now().Add(ownDialBudget(gw.cfg.DialTimeout))
	var backend net.Conn
	var pc *proxied
	for {
		var lease uint64
		var target Target
		var gen uint64
		if sc.rt.own && time.Now().After(dialer.Deadline) {
			return
		}
		if sc.rt.own {
			lease, target, gen, err = gw.pickOwnAmong(cands)
			if err != nil {
				return
			}
			// The opening names the declaration the tenant signed, and the declared port must be
			// the lease record's container port. Anything else opens nothing on this lease.
			d, port, expiry, ok := l.ownDeclaration(name, lease)
			// A declaration ends at its expiry block: from that block the route is closed.
			if !ok || port != target.ContainerPort || expiry <= l.ownHead() {
				cands = withoutLease(cands, lease)
				continue
			}
			target.Digest = d
		} else {
			lease, target, gen, err = gw.pickTarget()
			if err != nil {
				return
			}
		}
		if !l.setLease(sc, name, lease) {
			return
		}
		backend, pc, err = l.dialAttempts(gw, dialer, client, sc, name, lease, gen, target, dialer.Deadline)
		if err == nil {
			break
		}
		// A plain route has one target: a failed dial or opening ends the connection, not a new dial.
		if !sc.rt.own {
			return
		}
		// An own name tries its next lease after a refused opening or a failed dial.
		cands = withoutLease(cands, lease)
	}
	defer backend.Close()
	defer gw.untrack(pc)
	if !l.attach(sc, backend) {
		return // withdrawn during the dial
	}
	_ = backend.SetWriteDeadline(time.Now().Add(gw.cfg.IdleTimeout))
	if _, err := backend.Write(raw); err != nil {
		return
	}
	l.splice(gw, client, backend)
}

// splice copies both ways until either side ends, using the route's idle and
// lifetime limits.
func (l *SNIListener) splice(gw *Gateway, client, backend net.Conn) {
	gw.splice(client, backend, &l.panics)
}

// ownDeclaration reads the declaration of an own name on a lease from the own source.
func (l *SNIListener) ownDeclaration(name string, lease uint64) ([32]byte, uint16, uint64, bool) {
	l.mu.Lock()
	own := l.own
	l.mu.Unlock()
	if own == nil {
		return [32]byte{}, 0, 0, false
	}
	return own.OwnDeclaration(name, lease)
}

// ownDialBudget is the total time one visitor may spend dialling the leases of an own name: two
// dial timeouts, so a lease that is silent or unreachable cannot hold the visitor for longer.
func ownDialBudget(dialTimeout time.Duration) time.Duration {
	return 2 * dialTimeout
}

// errOpeningRefused is the answer when every opening of one lease was refused.
var errOpeningRefused = errors.New("gateway: the opening was refused on every digest of the lease")

// withoutLease returns the candidates except one lease.
func withoutLease(cands []uint64, lease uint64) []uint64 {
	out := make([]uint64, 0, len(cands))
	for _, c := range cands {
		if c != lease {
			out = append(out, c)
		}
	}
	return out
}

// dialAttempts opens one lease: the present digest first, and, on an own name whose renewal kept
// one, the previous digest once more when the Agent refuses the present one (renewal rule). It
// returns errOpeningRefused only when every attempt was refused.
func (l *SNIListener) dialAttempts(gw *Gateway, dialer net.Dialer, client net.Conn, sc *sniConn, name string, lease, gen uint64, target Target, budget time.Time) (net.Conn, *proxied, error) {
	attempts := []Target{target}
	if sc.rt.own {
		if prev, prevExpiry, ok := l.ownPreviousDeclaration(name, lease); ok && prevExpiry > l.ownHead() {
			prevTarget := target
			prevTarget.Digest = prev
			attempts = append(attempts, prevTarget)
		}
	}
	for _, t := range attempts {
		backend, pc, refused, err := dialOpened(gw, dialer, client, lease, gen, t, budget)
		if err == nil {
			return backend, pc, nil
		}
		if !refused {
			return nil, nil, err
		}
		// A silent lease has used its share of the visitor's budget: the other digest would wait
		// on it again, so the visitor goes on to the next lease at once.
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
	}
	return nil, nil, errOpeningRefused
}

// dialOpened dials the backend of a route, tracks the connection like a plain one, and sends the
// signed opening before the ClientHello is forwarded (Amendment 5, section 3). refused reports
// that the opening failed, the one case a retry with another digest can answer. On error nothing
// is left open.
func dialOpened(gw *Gateway, dialer net.Dialer, client net.Conn, lease, gen uint64, t Target, budget time.Time) (net.Conn, *proxied, bool, error) {
	backend, err := dialer.Dial("tcp", t.Endpoint)
	if err != nil {
		return nil, nil, false, err
	}
	// Tracked like a plain connection: a lease dropped or re-addressed while this one is open
	// closes it, and a drop during the dial refuses it (the gateway's connection rules).
	pc, ok := gw.track(lease, gen, t.Endpoint, client, backend)
	if !ok {
		backend.Close()
		return nil, nil, false, errors.New("gateway: route withdrawn during the dial")
	}
	opened := false
	defer func() {
		if !opened { // refused, or a panic while the answer was read: nothing stays open
			gw.untrack(pc)
			backend.Close()
		}
	}()
	if t.ContainerPort != 0 {
		// The answer is due by the visitor's total budget, so a silent lease does not outlast it
		until := time.Now().Add(OpeningAccept)
		if budget.Before(until) {
			until = budget
		}
		if err := performOpeningUntil(backend, gw.cfg.TransportKey, gw.cfg.GatewayAccount, t.Genesis, lease, t, until); err != nil {
			return nil, nil, true, err
		}
	}
	opened = true
	return backend, pc, false, nil
}

// ownPreviousDeclaration reads the digest a renewal replaced on an own name, from the own source.
func (l *SNIListener) ownPreviousDeclaration(name string, lease uint64) ([32]byte, uint64, bool) {
	l.mu.Lock()
	own := l.own
	l.mu.Unlock()
	if own == nil {
		return [32]byte{}, 0, false
	}
	return own.PreviousDigest(name, lease)
}

// ownHead is the finalized block of the last good refresh. With no own source it is zero,
// so nothing opens.
func (l *SNIListener) ownHead() uint64 {
	l.mu.Lock()
	own := l.own
	l.mu.Unlock()
	if own == nil {
		return 0
	}
	return own.HeadNumber()
}

// ownCandidates returns the live proven leases of an own-domain name, or none when
// no own-domain table is set.
func (l *SNIListener) ownCandidates(name string) []uint64 {
	l.mu.Lock()
	own := l.own
	l.mu.Unlock()
	if own == nil {
		return nil
	}
	return own.ServeAll(name)
}

// setLease records the lease a connection uses before its dial. An own-domain
// connection then checks the name's live leases again: a revocation that ran before
// the record is caught there, one that ran after it closes the connection. The same
// holds for a customer taken down: the account is recorded and checked under one lock.
func (l *SNIListener) setLease(sc *sniConn, name string, lease uint64) bool {
	l.mu.Lock()
	src := l.own
	own := sc.rt.own
	l.mu.Unlock()
	var account [32]byte
	var known bool
	if own && src != nil {
		account, known = src.OwnAccount(name, lease) // read outside the listener's lock, like the table
	}
	l.mu.Lock()
	if sc.closed || own && l.denied.account(account, known) {
		l.mu.Unlock()
		return false
	}
	sc.lease = lease
	sc.leased = true
	if own {
		sc.account, sc.known = account, known
	}
	l.mu.Unlock()
	if !own {
		return true
	}
	for _, c := range l.ownCandidates(name) {
		if c == lease {
			return true
		}
	}
	return false
}
