package gateway

import "errors"

// CustomerIntake is the declaration side of one customer: its own join, its own caller serving only
// that customer's consumer, and its own intake. Visitors still reach every customer through the shared
// front; only declarations are split, so one customer's declarations cannot fill another's join or
// places.
type CustomerIntake struct {
	Consumer [32]byte
	Declared *Declared
	Caller   *IngressCaller
	Intake   *Intake
}

// NewCustomerIntake builds the declaration side of one customer. The caller and the revision store are
// the gateway's own, the consumer is the only one the caller serves, and the head reader is shared.
func NewCustomerIntake(consumer [32]byte, gateway, ownGenesis [32]byte, reader LeaseReader, store *RevisionStore, present OwnPresentKey, head HeadReader) (*CustomerIntake, error) {
	if consumer == ([32]byte{}) {
		return nil, errors.New("a customer intake needs the customer's account")
	}
	caller, err := NewIngressCaller(gateway, ownGenesis, reader, store, present)
	if err != nil {
		return nil, err
	}
	caller.SetServedConsumers([][32]byte{consumer})
	declared := NewDeclared()
	in, err := NewIntake(caller, declared, head)
	if err != nil {
		return nil, err
	}
	return &CustomerIntake{Consumer: consumer, Declared: declared, Caller: caller, Intake: in}, nil
}

// Retire ends one customer's declarations in the order of Retire: its served place, then its open entries.
// The customer's names are ended on the listener by Retire; this is the declaration side only.
func (c *CustomerIntake) Retire() int {
	c.Caller.StopServing(c.Consumer)
	return c.Declared.CloseConsumer(c.Consumer)
}
