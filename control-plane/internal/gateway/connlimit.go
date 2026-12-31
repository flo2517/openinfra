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

// MaxCustomers is how many customers of a list one process may hold, each with its own intake.
const MaxCustomers = 32

// customerMaxConns bounds the connections one customer's intake holds at once. It is lower than a group's,
// because every customer's connections count in the one open-file limit of the process.
const customerMaxConns = 16

// groupReplicas is how many replicas a group may have on the chain (MaxReplicasPerGroup).
const groupReplicas = 8

// customerRouteConns is the connections one customer's route may open at once in a refresh: each
// replica's endpoint record read from every mailbox, or one proof of each replica.
func customerRouteConns(mailboxes int) int { return groupReplicas * (mailboxes + 1) }

// capListener accepts at most cap connections at once. A place is given back when its connection closes.
type capListener struct {
	net.Listener
	slots     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func limitConnections(ln net.Listener, n int) net.Listener {
	return &capListener{Listener: ln, slots: make(chan struct{}, n), done: make(chan struct{})}
}

// Accept waits for a place, unless the listener is closed first.
func (l *capListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &slotConn{Conn: c, release: func() { <-l.slots }}, nil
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
