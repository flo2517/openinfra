package queuenode

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Limits for a node that listens beyond loopback (ADR-084 Amendment 3). They apply before the chain is read,
// so a stranger costs the node a socket and a handshake deadline, not a lookup.
const (
	DefaultMaxConns          = 256
	DefaultMaxConnsPerSource = 16
	DefaultHandshakeTimeout  = 10 * time.Second
	DefaultMaxStreams        = 32
	// replicaCertPerNodePerMinute bounds ReplicaCertificate, the route that needs no caller.
	replicaCertPerNodePerMinute = 300
)

// ConnLimits are the listener's bounds. A zero field takes its default.
type ConnLimits struct {
	Total     int           // open connections, in total
	PerSource int           // open connections from one source address
	Handshake time.Duration // the time a client has to finish the TLS handshake
	Streams   uint32        // concurrent streams per connection
}

func (l ConnLimits) withDefaults() ConnLimits {
	if l.Total <= 0 {
		l.Total = DefaultMaxConns
	}
	if l.PerSource <= 0 {
		l.PerSource = DefaultMaxConnsPerSource
	}
	if l.Handshake <= 0 {
		l.Handshake = DefaultHandshakeTimeout
	}
	if l.Streams == 0 {
		l.Streams = DefaultMaxStreams
	}
	return l
}

// connGate counts the open connections, in total and per source address.
type connGate struct {
	mu     sync.Mutex
	limits ConnLimits
	total  int
	perSrc map[string]int
}

func (g *connGate) acquire(src string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.perSrc == nil {
		g.perSrc = map[string]int{}
	}
	if g.total >= g.limits.Total || g.perSrc[src] >= g.limits.PerSource {
		return false
	}
	g.total++
	g.perSrc[src]++
	return true
}

func (g *connGate) release(src string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.total--
	if g.perSrc[src]--; g.perSrc[src] <= 0 {
		delete(g.perSrc, src)
	}
}

// limitListener is the TLS listener for a node off loopback: each connection must finish its handshake within
// the limit, and the connections are counted by the gate until they close.
type limitListener struct {
	net.Listener
	cfg   *tls.Config
	gate  *connGate
	ready chan net.Conn
	done  chan struct{}
	once  sync.Once
	// loopDone is closed when the accept loop has returned.
	loopDone chan struct{}
}

// Accept retries after a failure that is not the end of the listener (a process out of file descriptors, a
// connection reset during accept), starting at acceptRetryFirst and doubling to acceptRetryMax, as net/http does.
const (
	acceptRetryFirst = 5 * time.Millisecond
	acceptRetryMax   = time.Second
)

func newLimitListener(ln net.Listener, cfg *tls.Config, limits ConnLimits) *limitListener {
	l := &limitListener{Listener: ln, cfg: cfg, gate: &connGate{limits: limits.withDefaults()},
		ready: make(chan net.Conn), done: make(chan struct{}), loopDone: make(chan struct{})}
	go l.acceptLoop()
	return l
}

// acceptLoop ends the listener only when it is closed: by Close, or when the underlying listener reports that it is
// closed. Any other error is logged, and the loop waits before it accepts again, so a process that runs out of
// descriptors keeps serving once they are free. The wait ends at once when Close is called.
func (l *limitListener) acceptLoop() {
	defer close(l.loopDone)
	wait := acceptRetryFirst
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				_ = l.Close()
				return
			}
			slog.Warn("queuenode: accept failed; retrying", "error", err, "wait", wait)
			select {
			case <-time.After(wait):
			case <-l.done:
				return
			}
			wait = min(2*wait, acceptRetryMax)
			continue
		}
		wait = acceptRetryFirst
		src := sourceOf(raw)
		if !l.gate.acquire(src) {
			_ = raw.Close()
			continue
		}
		go l.handshake(raw, src)
	}
}

func (l *limitListener) handshake(raw net.Conn, src string) {
	_ = raw.SetDeadline(time.Now().Add(l.gate.limits.Handshake))
	tc := tls.Server(raw, l.cfg)
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		l.gate.release(src)
		return
	}
	_ = raw.SetDeadline(time.Time{})
	c := &gatedConn{Conn: tc, release: func() { l.gate.release(src) }}
	select {
	case l.ready <- c:
	case <-l.done:
		_ = c.Close()
	}
}

// Accept returns the next connection whose handshake has finished.
func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops accepting. Connections already past the handshake are closed by their owners.
func (l *limitListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// gatedConn releases its slot once, when it closes.
type gatedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *gatedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func sourceOf(c net.Conn) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return sourceKey(a.IP)
	}
	return c.RemoteAddr().String()
}

// windowLimiter allows at most max events in any minute, for a route that no one has to authenticate.
type windowLimiter struct {
	mu     sync.Mutex
	max    int
	stamps []time.Time
}

func (l *windowLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stamps = prune(l.stamps, now.Add(-time.Minute))
	if len(l.stamps) >= l.max {
		return false
	}
	l.stamps = append(l.stamps, now)
	return true
}
