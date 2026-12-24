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
	"net"
	"sync"
	"sync/atomic"
	"time"
)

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
	// MaxConns bounds live connections in total and per source. Zero means 256 and 16.
	MaxConns, MaxConnsPerSource int
}

// Lifetime, idle and dial policy come from each route's Gateway configuration, so
// a route keeps one set of limits whether it is reached by name or not.

var (
	// ErrGatewayNotBuilt is returned for a route whose gateway did not come from New (SN6).
	ErrGatewayNotBuilt = errors.New("the route's gateway must be built by New")
	// ErrListenerStopped is returned by a second Serve on a listener that has stopped.
	ErrListenerStopped = errors.New("the SNI listener has stopped and cannot serve again")
	// ErrAlreadyServing is returned by a second Serve while the first is running.
	ErrAlreadyServing = errors.New("the SNI listener is already serving")
)

// defaultSNIMaxLifetime caps a connection until its route is known. It matches
// the gateway default.
const defaultSNIMaxLifetime = 15 * time.Minute

type sniRoute struct {
	gw    *Gateway
	conns map[*sniConn]struct{}
}

type sniConn struct {
	src    string
	rt     *sniRoute
	client net.Conn
	// backend and closed are guarded by SNIListener.mu.
	backend net.Conn
	closed  bool
}

// SNIListener routes connections by exact server name.
type SNIListener struct {
	cfg SNIConfig

	mu          sync.Mutex
	routes      map[string]*sniRoute
	ln          net.Listener
	stopped     bool
	live        int
	liveBySrc   map[string]int
	hellos      int
	hellosBySrc map[string]int
	helloQ      []*helloSlot // unfinished hellos, oldest first
	serving     bool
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
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxConnsPerSource == 0 {
		cfg.MaxConnsPerSource = 16
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, ErrNotLoopback
	}
	return &SNIListener{
		cfg:         cfg,
		routes:      map[string]*sniRoute{},
		liveBySrc:   map[string]int{},
		hellosBySrc: map[string]int{},
	}, nil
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
	l.mu.Lock()
	defer l.mu.Unlock()
	if rt, ok := l.routes[name]; ok {
		rt.gw = gw
		return nil
	}
	l.routes[name] = &sniRoute{gw: gw, conns: map[*sniConn]struct{}{}}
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
		go l.handle(conn)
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
	l.mu.Lock()
	if l.hellosBySrc[src] >= l.cfg.MaxHellosPerSource {
		if v := l.oldestHello(src); v != nil {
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
	defer l.mu.Unlock()
	if l.stopped {
		return nil, nil, false
	}
	rt := l.routes[name]
	if rt == nil {
		return nil, nil, false
	}
	if l.live >= l.cfg.MaxConns || l.liveBySrc[src] >= l.cfg.MaxConnsPerSource {
		return nil, nil, false
	}
	sc := &sniConn{src: src, rt: rt, client: client}
	l.live++
	l.liveBySrc[src]++
	rt.conns[sc] = struct{}{}
	return sc, rt.gw, true
}

func (l *SNIListener) release(sc *sniConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(sc.rt.conns, sc)
	l.live--
	if l.liveBySrc[sc.src]--; l.liveBySrc[sc.src] == 0 {
		delete(l.liveBySrc, sc.src)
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

func (l *SNIListener) handle(client net.Conn) {
	defer client.Close()
	src := sourceKey(client.RemoteAddr().String())
	slot, ok := l.admitHello(src, client)
	if !ok {
		return
	}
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

	lease, target, gen, err := gw.pickTarget()
	if err != nil {
		return
	}
	own, err := buildOwn(gw.cfg, readInterfaces)
	if err != nil {
		return
	}
	dialer := net.Dialer{Timeout: gw.cfg.DialTimeout, Control: dialControl(gw.cfg.AllowLoopbackEndpoints, own)}
	backend, err := dialer.Dial("tcp", target.Endpoint)
	if err != nil {
		return
	}
	defer backend.Close()
	// Tracked like a plain connection: a lease dropped or re-addressed while this one is open
	// closes it, and a drop during the dial refuses it (the gateway's connection rules).
	pc, ok := gw.track(lease, gen, target.Endpoint, client, backend)
	if !ok {
		return
	}
	defer gw.untrack(pc)
	// The signed opening comes before the ClientHello is forwarded (Amendment 5, section 3).
	if target.ContainerPort != 0 {
		if err := performOpening(backend, gw.cfg.TransportKey, gw.cfg.GatewayAccount, target.Genesis, lease, target); err != nil {
			return
		}
	}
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
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	touch := func() { lastActive.Store(time.Now().UnixNano()) }
	stop := make(chan struct{})
	go gw.watch(&lastActive, stop, client, backend)
	done := make(chan struct{}, 2)
	go func() { gw.pump(backend, client, touch); closeWrite(backend); done <- struct{}{} }()
	go func() { gw.pump(client, backend, touch); closeWrite(client); done <- struct{}{} }()
	<-done
	<-done
	close(stop)
}
