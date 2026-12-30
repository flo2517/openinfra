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

// TakeDown is the operator's take-down list: exact host names, and customers' accounts. The zero
// value takes nothing down.
type TakeDown struct {
	Names    map[string]struct{}
	Accounts map[[32]byte]struct{}
}

func (t TakeDown) name(n string) bool {
	_, taken := t.Names[n]
	return taken
}

// account reports whether a customer is taken down. While an account is listed, a connection whose
// customer is not known is refused too: it could be that one.
func (t TakeDown) account(a [32]byte, known bool) bool {
	if len(t.Accounts) == 0 {
		return false
	}
	_, taken := t.Accounts[a]
	return taken || !known
}

func (t TakeDown) equal(o TakeDown) bool {
	if len(t.Names) != len(o.Names) || len(t.Accounts) != len(o.Accounts) {
		return false
	}
	for n := range t.Names {
		if !o.name(n) {
			return false
		}
	}
	for a := range t.Accounts {
		if _, ok := o.Accounts[a]; !ok {
			return false
		}
	}
	return true
}

// ReadTakeDown reads the operator's take-down list, one entry per line: a lower-case host name
// (that exact name, not the names under it), or "account" and the customer's account, 32 bytes of
// hex. '#' starts a comment. Any other line refuses the whole list, so the caller keeps the list it
// has rather than taking names down or putting them back by accident.
func ReadTakeDown(path string) (TakeDown, error) {
	f, err := os.Open(path)
	if err != nil {
		return TakeDown{}, err
	}
	defer f.Close()
	list := TakeDown{Names: map[string]struct{}{}, Accounts: map[[32]byte]struct{}{}}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case len(fields) == 1 && fields[0] != "account" && listedHostName(fields[0]):
			list.Names[fields[0]] = struct{}{}
		case len(fields) == 2 && fields[0] == "account":
			raw, err := hex.DecodeString(strings.TrimPrefix(fields[1], "0x"))
			if err != nil || len(raw) != 32 {
				return TakeDown{}, fmt.Errorf("take-down list line %d: the account is not 32 bytes of hex", n)
			}
			list.Accounts[[32]byte(raw)] = struct{}{}
		default:
			return TakeDown{}, fmt.Errorf("take-down list line %d is neither a plain lower-case host name nor \"account\" and 32 bytes of hex", n)
		}
	}
	if err := sc.Err(); err != nil {
		return TakeDown{}, err
	}
	return list, nil
}

// listedHostName accepts a plain host name whose labels a DNS name can hold, so an account written
// without the word "account" is an error, not a name that never matches.
func listedHostName(s string) bool {
	if !plainHostName([]byte(s)) {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

// SetGroupAccount says which customer the plain routes serve, so that taking that customer down
// closes them. Without it, the plain routes are closed while any account is listed.
func (l *SNIListener) SetGroupAccount(account [32]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.group = account
}

// SetTakeDown makes list the whole take-down list. A connection for a name or a customer on it is
// closed at once, both ends, and no new one is admitted. The routes stay, so what comes off the
// list is served again without a restart. It returns how many connections it closed.
func (l *SNIListener) SetTakeDown(list TakeDown) int {
	l.mu.Lock()
	l.denied = list
	var conns []*sniConn
	for n, rt := range l.routes {
		for sc := range rt.conns {
			// An own connection with no lease yet is checked when it takes one.
			settled := !rt.own || sc.leased
			if list.name(n) || settled && list.account(sc.account, sc.known) {
				sc.closed = true
				conns = append(conns, sc)
			}
		}
	}
	l.mu.Unlock()
	for _, sc := range conns {
		l.closeConn(sc)
	}
	return len(conns)
}

// WatchTakeDown re-reads path every interval until ctx ends, and applies each list that differs
// from inForce, the list the caller read and set before it served. A read that fails is logged and
// the list in force stays; a missing file is a failed read too, so an empty file is what takes
// nothing down.
func WatchTakeDown(ctx context.Context, l *SNIListener, path string, inForce TakeDown, every time.Duration, logf func(format string, args ...any)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			list, err := ReadTakeDown(path)
			if err != nil {
				logf("take-down: the list is not read, the list in force stays: %v", err)
				continue
			}
			if list.equal(inForce) {
				continue
			}
			closed := l.SetTakeDown(list)
			inForce = list
			logf("take-down: a new list is in force: %d name(s), %d account(s); %d connection(s) closed",
				len(list.Names), len(list.Accounts), closed)
		}
	}
}
