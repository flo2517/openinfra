package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// The customer list of the command (--customer-list). Each customer has its own declaration intake on
// the loopback address written in its line, and the addresses are checked against the command's own
// listeners. Off by default. This stage starts no customer route: a name is served only once its
// customer's route is built, so until then no name is served for any customer.

// customerReadsTotal and customerReadsEach are the chain reads of all customers' intakes at once, and
// each customer's share of them.
const (
	customerReadsTotal = 32
	customerReadsEach  = 8
)

// customerSlot is one customer in force: its name, its entry, and its own declaration intake.
type customerSlot struct {
	name   string
	entry  gateway.CustomerEntry
	intake *gateway.CustomerIntake
}

// customerIntakes is the customers in force, by account.
type customerIntakes struct {
	// group is the consumer of the command's own group. It has its intake already (--intake).
	group  [32]byte
	list   gateway.CustomerList
	byAcct map[[32]byte]*customerSlot
}

// sameListen reports whether two listen addresses are the same address and port.
func sameListen(a, b string) bool {
	ha, pa, err := net.SplitHostPort(a)
	if err != nil {
		return false
	}
	hb, pb, err := net.SplitHostPort(b)
	if err != nil {
		return false
	}
	ia, ib := net.ParseIP(ha), net.ParseIP(hb)
	return ia != nil && ib != nil && ia.Equal(ib) && pa == pb
}

// check refuses a list the command cannot hold: a customer that is the command's own group, whose
// declarations would be split over two intakes, or an address of one of the command's own listeners.
func (cs *customerIntakes) check(list gateway.CustomerList, reserved map[string]string) error {
	for _, name := range sortedNames(list) {
		if list[name].Account == cs.group {
			return fmt.Errorf("customer %s: its account is --consumer, which has its intake already", name)
		}
	}
	return checkCustomerAddresses(list, reserved)
}

// checkCustomerAddresses refuses a list in which a customer's intake address is the address of one of
// the command's own listeners. reserved maps each listener's flag to its address; an empty one is skipped.
func checkCustomerAddresses(list gateway.CustomerList, reserved map[string]string) error {
	for _, name := range sortedNames(list) {
		e := list[name]
		for flag, addr := range reserved {
			if addr != "" && sameListen(e.Intake, addr) {
				return fmt.Errorf("customer %s: its intake address %s is the address of %s, which the command already listens on", name, e.Intake, flag)
			}
		}
	}
	return nil
}

func sortedNames(list gateway.CustomerList) []string {
	names := make([]string, 0, len(list))
	for n := range list {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// newCustomerIntakes builds one intake per customer account, after the address checks. build is the
// command's own builder of a customer's intake from the shared pieces. Nothing is started here.
func newCustomerIntakes(group [32]byte, list gateway.CustomerList, reserved map[string]string, build func(gateway.CustomerEntry) (*gateway.CustomerIntake, error)) (*customerIntakes, error) {
	cs := &customerIntakes{group: group, list: list, byAcct: map[[32]byte]*customerSlot{}}
	if err := cs.check(list, reserved); err != nil {
		return nil, err
	}
	for _, name := range sortedNames(list) {
		e := list[name]
		if _, ok := cs.byAcct[e.Account]; ok {
			continue // one intake per customer, however many names it has
		}
		in, err := build(e)
		if err != nil {
			return nil, fmt.Errorf("customer %s: %w", name, err)
		}
		cs.byAcct[e.Account] = &customerSlot{name: name, entry: e, intake: in}
	}
	return cs, nil
}

// startAll starts every customer's intake on its own address. A start that fails stops the command.
func (cs *customerIntakes) startAll(ctx context.Context, logf func(format string, args ...any)) error {
	for _, acct := range sortedAccounts(cs.byAcct) {
		slot := cs.byAcct[acct]
		addr, err := slot.intake.Start(ctx, slot.entry.Intake)
		if err != nil {
			return fmt.Errorf("customer %s: its intake %s: %w", slot.name, slot.entry.Intake, err)
		}
		logf("customer %s: intake at %s, commitment %x", slot.name, addr, slot.entry.Commitment)
	}
	return nil
}

func sortedAccounts(m map[[32]byte]*customerSlot) [][32]byte {
	out := make([][32]byte, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return string(out[i][:]) < string(out[j][:]) })
	return out
}

// retireAccount takes one customer out: its names, its served place and open entries, and its intake,
// in the order of gateway.RetireCustomer. endOwn ends its own-domain names; the command refuses
// --customer-list with --own-domain, so there are none to end.
func (cs *customerIntakes) retireAccount(acct [32]byte, l *gateway.SNIListener) (names, entries int, err error) {
	slot, ok := cs.byAcct[acct]
	if !ok {
		return 0, 0, nil
	}
	delete(cs.byAcct, acct)
	return gateway.RetireCustomer(slot.intake, l, func([32]byte) int { return 0 })
}

// sameEntries compares two lists entry by entry.
func sameEntries(a, b gateway.CustomerList) bool {
	if len(a) != len(b) {
		return false
	}
	for n, e := range a {
		if other, ok := b[n]; !ok || other != e {
			return false
		}
	}
	return true
}

// watch reads the list every interval until ctx ends. A list that cannot be read, or that moves a
// customer's address, or that collides with the command's listeners, is not applied: the list in force
// stays. A customer that is taken out is retired first, then the names are applied, so a removed account
// is never given a name again. A customer whose intake could not be built or started is tried again.
func (cs *customerIntakes) watch(ctx context.Context, path string, l *gateway.SNIListener, reserved map[string]string, every time.Duration,
	build func(gateway.CustomerEntry) (*gateway.CustomerIntake, error), start func(context.Context, *customerSlot) error,
	gatewayFor func(gateway.CustomerEntry) (*gateway.Gateway, error), logf func(format string, args ...any)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		cs.reload(ctx, path, l, reserved, build, start, gatewayFor, logf)
	}
}

// complete reports whether every customer of the list has its intake.
func (cs *customerIntakes) complete(list gateway.CustomerList) bool {
	for _, e := range list {
		if _, ok := cs.byAcct[e.Account]; !ok {
			return false
		}
	}
	return true
}

// reload reads the list once and applies it.
func (cs *customerIntakes) reload(ctx context.Context, path string, l *gateway.SNIListener, reserved map[string]string,
	build func(gateway.CustomerEntry) (*gateway.CustomerIntake, error), start func(context.Context, *customerSlot) error,
	gatewayFor func(gateway.CustomerEntry) (*gateway.Gateway, error), logf func(format string, args ...any)) {
	list, err := gateway.ReadCustomerList(path)
	if err != nil {
		logf("customer list: not read, the list in force stays: %v", err)
		return
	}
	if err := gateway.CheckIntakesUnchanged(cs.list, list); err != nil {
		logf("customer list: not applied, the list in force stays: %v", err)
		return
	}
	if err := cs.check(list, reserved); err != nil {
		logf("customer list: not applied, the list in force stays: %v", err)
		return
	}
	if sameEntries(list, cs.list) && cs.complete(list) {
		return
	}
	// Retire the customers that are taken out, before any name is applied.
	inForce := map[[32]byte]bool{}
	for _, e := range list {
		inForce[e.Account] = true
	}
	for _, acct := range sortedAccounts(cs.byAcct) {
		if !inForce[acct] {
			names, entries, err := cs.retireAccount(acct, l)
			logf("customer list: a customer is taken out: %d names and %d entries ended (%v)", names, entries, err)
		}
	}
	// Start the customers that are new, each on its own address.
	for _, name := range sortedNames(list) {
		e := list[name]
		if _, ok := cs.byAcct[e.Account]; ok {
			continue
		}
		in, err := build(e)
		if err != nil {
			logf("customer list: %s not built, its names are not served: %v", name, err)
			continue
		}
		slot := &customerSlot{name: name, entry: e, intake: in}
		if err := start(ctx, slot); err != nil {
			in.Stop()
			logf("customer list: %s: its intake did not start, it is tried again: %v", name, err)
			continue
		}
		cs.byAcct[e.Account] = slot
	}
	cs.list = list
	if _, err := l.ApplyCustomerList(list, gatewayFor); err != nil {
		logf("customer list: applied with errors: %v", err)
	}
}

// errNoRoute is what a customer's name gets until the customer's route is built: no name is served.
var errNoRoute = errors.New("this customer's route is not built yet, so no name is served for it")

// noRoute is the gateway lookup of this stage.
func noRoute(gateway.CustomerEntry) (*gateway.Gateway, error) { return nil, errNoRoute }
