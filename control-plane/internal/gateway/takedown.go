package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// ErrNameDenied: the operator has taken this name down, so no route is made for it.
var ErrNameDenied = errors.New("the name is taken down by the operator")

// ReadTakeDown reads the operator's take-down list: one lower-case host name per line, with
// '#' starting a comment. Any other line refuses the whole list, so the caller keeps the list
// it has rather than taking names down or putting them back by accident.
func ReadTakeDown(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var names []string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if !plainHostName([]byte(line)) {
			return nil, fmt.Errorf("take-down list line %d: %q is not a plain lower-case host name", n, line)
		}
		names = append(names, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return names, nil
}

// SetTakeDown makes names the whole take-down list: a name no longer listed may be routed
// again, and a name listed closes its live connections at once. It returns how many
// connections it closed.
func (l *SNIListener) SetTakeDown(names []string) int {
	next := make(map[string]struct{}, len(names))
	for _, n := range names {
		next[n] = struct{}{}
	}
	l.mu.Lock()
	l.denied = next
	var withdraw []string
	for n := range next {
		if _, routed := l.routes[n]; routed {
			withdraw = append(withdraw, n)
		}
	}
	l.mu.Unlock()
	closed := 0
	for _, n := range withdraw {
		closed += l.RemoveRoute(n)
	}
	return closed
}

// WatchTakeDown re-reads path every interval until ctx ends, and applies each good read. A read
// that fails is logged and the list in force stays. A missing file is a failed read too.
func WatchTakeDown(ctx context.Context, l *SNIListener, path string, every time.Duration, logf func(format string, args ...any)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			names, err := ReadTakeDown(path)
			if err != nil {
				logf("take-down: the list is not read, the list in force stays: %v", err)
				continue
			}
			if closed := l.SetTakeDown(names); closed > 0 {
				logf("take-down: %d connection(s) closed for the names taken down", closed)
			}
		}
	}
}
