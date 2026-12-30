package gateway

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"
)

// CustomerList maps each name served for a customer to that customer's account.
type CustomerList map[string][32]byte

// ReadCustomerList reads the list: one line a name and the customer's account (32 bytes of hex),
// '#' starts a comment. Any other line refuses the whole list, so the caller keeps the list it has.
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
		case len(fields) == 2 && listedHostName(fields[0]):
			raw, err := hex.DecodeString(strings.TrimPrefix(fields[1], "0x"))
			if err != nil || len(raw) != 32 || [32]byte(raw) == ([32]byte{}) {
				return nil, fmt.Errorf("customer list line %d: the account is not 32 non-zero bytes of hex", n)
			}
			if _, dup := list[fields[0]]; dup {
				return nil, fmt.Errorf("customer list line %d: the name is listed twice", n)
			}
			list[fields[0]] = [32]byte(raw)
		default:
			return nil, fmt.Errorf("customer list line %d is not a host name and an account", n)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return list, nil
}

// ownedNames returns the names served for a customer, and their customer.
func (l *SNIListener) ownedNames() CustomerList {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := CustomerList{}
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
func (l *SNIListener) ApplyCustomerList(list CustomerList, gatewayFor func(account [32]byte) (*Gateway, error)) (int, error) {
	owned := l.ownedNames()
	closed := 0
	var errs []string
	for name, account := range owned {
		if want, listed := list[name]; !listed || want != account {
			closed += l.RemoveRoute(name)
		}
	}
	for name, account := range list {
		if owned[name] == account {
			continue
		}
		gw, err := gatewayFor(account)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if err := l.SetRouteFor(name, account, gw); err != nil {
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
	gatewayFor func(account [32]byte) (*Gateway, error), logf func(format string, args ...any)) {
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
	for n, acc := range a {
		if other, ok := b[n]; !ok || other != acc {
			return false
		}
	}
	return true
}
