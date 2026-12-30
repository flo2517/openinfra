package gateway

import (
	"net"
	"sync"
)

// intakeMaxConns bounds the connections an intake's HTTP server holds at once. Each connection holds
// an open file of the whole process, and the server has no limit of its own. A connection that is
// not accepted waits in the kernel's queue. A slow one ends by the intake's read timeout, which frees
// its place. The cap is for all the callers together: a limit per source belongs in front of the intake.
const intakeMaxConns = 128

// intakeListeners is how many intakes one process may serve: the group's and the own-domain one.
const intakeListeners = 2

// capListener accepts at most cap connections at once. A place is given back when its connection closes.
type capListener struct {
	net.Listener
	slots     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	// perSource counts the open connections of each source (sourceKey); a source at its limit has
	// its new connection closed at once, so one source cannot hold every place.
	mu        sync.Mutex
	perSource map[string]int
	maxPer    int
}

// intakeMaxPerSource bounds the connections one source holds on an intake. It is the listener's own
// view; behind a TLS front every caller of the front shares the front's address.
const intakeMaxPerSource = 8

func limitConnections(ln net.Listener, n int) net.Listener {
	return &capListener{Listener: ln, slots: make(chan struct{}, n), done: make(chan struct{}),
		perSource: map[string]int{}, maxPer: intakeMaxPerSource}
}

// Accept waits for a place, unless the listener is closed first.
func (l *capListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.slots
			return nil, err
		}
		src := sourceKey(c.RemoteAddr().String())
		if !l.takeSource(src) {
			_ = c.Close()
			continue
		}
		return &slotConn{Conn: c, release: func() {
			l.giveSource(src)
			<-l.slots
		}}, nil
	}
}

// takeSource counts one connection of src, or refuses it at the source's limit.
func (l *capListener) takeSource(src string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perSource[src] >= l.maxPer {
		return false
	}
	l.perSource[src]++
	return true
}

func (l *capListener) giveSource(src string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perSource[src]--; l.perSource[src] <= 0 {
		delete(l.perSource, src)
	}
}

// Close stops the listener, and a waiting Accept returns at once.
func (l *capListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// slotConn gives its place back once, when it is closed.
type slotConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
