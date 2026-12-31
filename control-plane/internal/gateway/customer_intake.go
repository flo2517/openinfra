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

	mu   sync.Mutex
	stop func()
}

// NewCustomerIntake builds the declaration side of one customer. The revision store, the lease reader,
// the key reader, the head reader and the chain-read share are the gateway's shared ones. The caller
// serves only the customer's consumer, and reads under the customer's own share.
func NewCustomerIntake(consumer [32]byte, gateway, ownGenesis [32]byte, reader LeaseReader, store *RevisionStore, present OwnPresentKey, head HeadReader, reads *ReadShare) (*CustomerIntake, error) {
	if consumer == ([32]byte{}) {
		return nil, errors.New("a customer intake needs the customer's account")
	}
	caller, err := NewIngressCaller(gateway, ownGenesis, reader, store, present)
	if err != nil {
		return nil, err
	}
	caller.SetServedConsumers([][32]byte{consumer})
	caller.reads = reads
	caller.readKey = consumer
	declared := NewDeclared()
	in, err := NewIntake(caller, declared, head)
	if err != nil {
		return nil, err
	}
	return &CustomerIntake{Consumer: consumer, Declared: declared, Caller: caller, Intake: in}, nil
}

// Start listens on addr (loopback only) and serves the intake until Stop. It returns the bound address.
func (c *CustomerIntake) Start(ctx context.Context, addr string) (net.Addr, error) {
	ln, err := c.Intake.Listen(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.stop = func() {
		cancel()
		_ = ln.Close()
	}
	c.mu.Unlock()
	go func() { _ = c.Intake.Serve(ctx, ln) }()
	return ln.Addr(), nil
}

// Stop closes the customer's intake: no new declaration is read, and the listener is closed.
func (c *CustomerIntake) Stop() {
	c.mu.Lock()
	stop := c.stop
	c.stop = nil
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// RetireCustomer takes one customer out in one step: its names on the listener are removed first, then
// its served place, then its open entries (Retire), and its intake is closed. It returns the names
// removed and the entries closed.
func RetireCustomer(c *CustomerIntake, l *SNIListener) (names, entries int) {
	names, entries = Retire(c.Consumer, l, c.Declared, c.Caller)
	c.Stop()
	return names, entries
}
