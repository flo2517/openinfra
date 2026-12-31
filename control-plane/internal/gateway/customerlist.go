package gateway

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// CustomerEntry is a customer: its account, the commitment of the replica group it is served by, and
// the loopback address its own declaration intake listens on (host and explicit port, never port 0).
type CustomerEntry struct {
	Account    [32]byte
	Commitment [32]byte
	Intake     string
}

// CustomerList maps each name served for a customer to that customer.
type CustomerList map[string]CustomerEntry

// ReadCustomerList reads the list: one line a name, the customer's account and its commitment (32
// bytes of hex each), and the loopback address of its declaration intake with an explicit port. '#'
// starts a comment. A line with a missing or malformed field refuses the whole list, and so does an
// intake address that is not loopback, has no explicit port, or is used by two customers. A customer
// has one intake, so all of its names carry the same address. The caller keeps the list it has.
func ReadCustomerList(path string) (CustomerList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	list := CustomerList{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case len(fields) == 4 && listedHostName(fields[0]):
			account, err := hex32Field(fields[1])
			if err != nil {
				return nil, fmt.Errorf("customer list line %d: the account is not 32 non-zero bytes of hex", n)
			}
			commitment, err := hex32Field(fields[2])
			if err != nil {
				return nil, fmt.Errorf("customer list line %d: the commitment is not 32 non-zero bytes of hex", n)
			}
			intake, err := loopbackIntake(fields[3])
			if err != nil {
				return nil, fmt.Errorf("customer list line %d: the intake address: %v", n, err)
			}
			if _, dup := list[fields[0]]; dup {
				return nil, fmt.Errorf("customer list line %d: the name is listed twice", n)
			}
			for other, e := range list {
				if e.Account == account && e.Intake != intake {
					return nil, fmt.Errorf("customer list line %d: the customer has another intake address at %s", n, other)
				}
				if e.Account != account && e.Intake == intake {
					return nil, fmt.Errorf("customer list line %d: the intake address is used by another customer, at %s", n, other)
				}
			}
			list[fields[0]] = CustomerEntry{Account: account, Commitment: commitment, Intake: intake}
		default:
			return nil, fmt.Errorf("customer list line %d is not a host name, an account, a commitment and an intake address", n)
		}
	}
	customers := map[[32]byte]struct{}{}
	for _, e := range list {
		customers[e.Account] = struct{}{}
	}
	if len(customers) > MaxCustomers {
		return nil, fmt.Errorf("the customer list holds %d customers, at most %d", len(customers), MaxCustomers)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return list, nil
}

// hex32Field reads 32 non-zero bytes of hex, with an optional 0x.
func hex32Field(s string) ([32]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(raw) != 32 || [32]byte(raw) == ([32]byte{}) {
		return [32]byte{}, errors.New("not 32 non-zero bytes of hex")
	}
	return [32]byte(raw), nil
}

// ownedNames returns the names served for a customer, and the account of each.
func (l *SNIListener) ownedNames() map[string][32]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string][32]byte{}
	for name, rt := range l.routes {
		if rt.owned {
			out[name] = rt.owner
		}
	}
	return out
}

// ApplyCustomerList makes list the names served for customers. A name no longer listed is removed,
// and a name that moves to another customer is removed first, which closes its connections.
// gatewayFor builds the gateway of a customer that gets a new name. A name that cannot be set is
// reported, and the others are still applied. It returns how many connections it closed.
func (l *SNIListener) ApplyCustomerList(list CustomerList, gatewayFor func(CustomerEntry) (*Gateway, error)) (int, error) {
	owned := l.ownedNames()
	closed := 0
	var errs []string
	for name, account := range owned {
		if want, listed := list[name]; !listed || want.Account != account {
			closed += l.RemoveRoute(name)
		}
	}
	for name, entry := range list {
		if owned[name] == entry.Account {
			continue
		}
		gw, err := gatewayFor(entry)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if err := l.SetRouteFor(name, entry.Account, gw); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
		}
	}
	if len(errs) > 0 {
		return closed, fmt.Errorf("customer list: %s", strings.Join(errs, "; "))
	}
	return closed, nil
}

// WatchCustomerList reads path every interval until ctx ends, and applies each list that differs from
// inForce, the list the caller applied before it served. A read that fails is logged and the list in
// force stays. An empty file is a list with no names: everything served for a customer is removed.
func WatchCustomerList(ctx context.Context, l *SNIListener, path string, inForce CustomerList, every time.Duration,
	gatewayFor func(CustomerEntry) (*Gateway, error), logf func(format string, args ...any)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			list, err := ReadCustomerList(path)
			if err != nil {
				logf("customer list: not read, the list in force stays: %v", err)
				continue
			}
			if err := CheckIntakesUnchanged(inForce, list); err != nil {
				logf("customer list: not applied, the list in force stays: %v", err)
				continue
			}
			if sameCustomerList(list, inForce) {
				continue
			}
			closed, err := l.ApplyCustomerList(list, gatewayFor)
			if err != nil {
				logf("customer list: applied with errors: %v", err)
			}
			inForce = list
			logf("customer list: a new list is in force: %d name(s); %d connection(s) closed", len(list), closed)
		}
	}
}

func sameCustomerList(a, b CustomerList) bool {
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

// loopbackIntake checks an intake address: a loopback IP literal, an explicit port that is not 0.
func loopbackIntake(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", errors.New("not host:port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("not a loopback IP literal")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", errors.New("the port must be explicit, a number from 1 to 65535")
	}
	// Written back from the number, so one address has one spelling.
	return net.JoinHostPort(ip.String(), strconv.FormatUint(p, 10)), nil
}

// CheckIntakesUnchanged refuses a reloaded list in which a customer that is in force has another intake
// address. The address changes only with a restart, so no customer's declarations move without one.
func CheckIntakesUnchanged(inForce, next CustomerList) error {
	byAccount := map[[32]byte]string{}
	for _, e := range inForce {
		byAccount[e.Account] = e.Intake
	}
	for name, e := range next {
		if was, ok := byAccount[e.Account]; ok && was != e.Intake {
			return fmt.Errorf("%s: the intake address changed; it changes only with a restart", name)
		}
	}
	return nil
}
