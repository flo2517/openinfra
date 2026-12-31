package gateway

import (
	"context"
	"errors"
	"net"
	"sync"
)

// CustomerIntake is the declaration side of one customer: its own join, its own caller serving only
// that customer's consumer, and its own intake on loopback. Visitors still reach every customer through
// the shared front; only declarations are split.
type CustomerIntake struct {
	Consumer [32]byte
	Declared *Declared
	Caller   *IngressCaller
	Intake   *Intake

	mu      sync.Mutex
	started bool
	stopped bool
	stop    func()
}

// NewCustomerIntake builds the declaration side of one customer. The revision store, the lease reader,
// the key reader, the latest block and the chain-read share are the gateway's shared ones, so every
// intake reads the same latest block once per request. The chain-read share is required: a customer
// without one would read without a limit.
func NewCustomerIntake(consumer [32]byte, gateway, ownGenesis [32]byte, reader LeaseReader, store *RevisionStore, present OwnPresentKey, head *SharedHead, reads *ReadShare) (*CustomerIntake, error) {
	if consumer == ([32]byte{}) {
		return nil, errors.New("a customer intake needs the customer's account")
	}
	if reads == nil {
		return nil, errors.New("a customer intake needs a chain-read share: without one it would read without a limit")
	}
	if head == nil {
		return nil, errors.New("a customer intake needs the shared latest block")
	}
	caller, err := NewIngressCaller(gateway, ownGenesis, reader, store, present)
	if err != nil {
		return nil, err
	}
	caller.SetServedConsumers([][32]byte{consumer})
	caller.reads = reads
	caller.readKey = consumer
	declared := NewDeclared()
	in, err := NewIntake(caller, declared, head.Read)
	if err != nil {
		return nil, err
	}
	in.maxConns = customerMaxConns
	return &CustomerIntake{Consumer: consumer, Declared: declared, Caller: caller, Intake: in}, nil
}

// Start listens on addr (loopback only) and serves the intake until Stop. It returns the bound address.
// An intake starts once: a second start, or a start after Stop, is refused, so no earlier listener can
// stay open for a customer that was stopped.
func (c *CustomerIntake) Start(ctx context.Context, addr string) (net.Addr, error) {
	// The lock is held while the listener opens, so a Stop at the same moment either comes first, and
	// refuses the start, or finds the listener and closes it.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started || c.stopped {
		return nil, errors.New("a customer intake starts once, and not after it is stopped")
	}
	ln, err := c.Intake.Listen(addr)
	if err != nil {
		return nil, err
	}
	c.started = true
	ctx, cancel := context.WithCancel(ctx)
	c.stop = func() {
		cancel()
		_ = ln.Close()
	}
	go func() { _ = c.Intake.Serve(ctx, ln) }()
	return ln.Addr(), nil
}

// Stop closes the customer's intake: no new declaration is read, and the listener is closed. A stopped
// intake does not start again.
func (c *CustomerIntake) Stop() {
	c.mu.Lock()
	stop := c.stop
	c.stop = nil
	c.stopped = true
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// RetireCustomer takes one customer out in one step. Its own-domain names and routes are ended first by
// endOwn (the own-domain table is the command's), then its names on the listener and its served place and
// open entries (Retire), and its intake is closed last. endOwn is required, so a removal always ends the
// customer's own names too. It returns the names removed on the listener and the entries closed.
func RetireCustomer(c *CustomerIntake, l *SNIListener, endOwn func(consumer [32]byte) int) (names, entries int, err error) {
	if endOwn == nil {
		return 0, 0, errors.New("a removal needs the own-domain names ended as well")
	}
	endOwn(c.Consumer)
	names, entries = Retire(c.Consumer, l, c.Declared, c.Caller)
	c.Stop()
	return names, entries, nil
}
