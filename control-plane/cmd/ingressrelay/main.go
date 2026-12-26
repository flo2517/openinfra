// Command ingressrelay is the relay of ADR-069 Amendment 5. It is off unless started, and it
// listens on its configured addresses (never a wildcard). It takes its table from the Agent over
// a local socket and holds no provider key and no Docker access.
//
// By default it listens on one address (--listen). An operator may give a range of ports on one
// host (--listen-range host:lo-hi); the range is checked at start and must not exceed maxPorts.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/openinfra/network/internal/ingressrelay"
)

// maxPorts bounds a range: one relay process serves at most this many lease ports.
const maxPorts = 16

// listenAddresses checks --listen or --listen-range and returns the addresses to bind.
func listenAddresses(listen, listenRange string) ([]string, error) {
	if listenRange == "" {
		host, port, err := net.SplitHostPort(listen)
		if err != nil {
			return nil, fmt.Errorf("--listen: %w", err)
		}
		if err := checkHost(host); err != nil {
			return nil, err
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, fmt.Errorf("--listen: %q is not a port", port)
		}
		return []string{listen}, nil
	}
	host, span, err := net.SplitHostPort(listenRange)
	if err != nil {
		return nil, fmt.Errorf("--listen-range: %w", err)
	}
	if err := checkHost(host); err != nil {
		return nil, err
	}
	lo, hi, ok := strings.Cut(span, "-")
	if !ok {
		return nil, errors.New("--listen-range: the ports are lo-hi, for example 20500-20501")
	}
	first, err := strconv.ParseUint(lo, 10, 16)
	if err != nil || first == 0 {
		return nil, fmt.Errorf("--listen-range: the first port %q is not a port", lo)
	}
	last, err := strconv.ParseUint(hi, 10, 16)
	if err != nil || last == 0 {
		return nil, fmt.Errorf("--listen-range: the last port %q is not a port", hi)
	}
	if last < first {
		return nil, fmt.Errorf("--listen-range: the range %d-%d is inverted", first, last)
	}
	if n := last - first + 1; n > maxPorts {
		return nil, fmt.Errorf("--listen-range: %d ports is more than the %d a relay serves", n, maxPorts)
	}
	addrs := make([]string, 0, last-first+1)
	for p := first; p <= last; p++ {
		addrs = append(addrs, net.JoinHostPort(host, strconv.FormatUint(p, 10)))
	}
	return addrs, nil
}

func checkHost(host string) error {
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return errors.New("the listen address must name one literal address, not a wildcard")
	}
	return nil
}

func main() {
	listen := flag.String("listen", "", "the published address P (host:port); never a wildcard")
	listenRange := flag.String("listen-range", "", "instead of --listen: host:lo-hi, the ports one relay serves (at most 16)")
	agentSocket := flag.String("agent-socket", "", "the Agent's local socket")
	agentUID := flag.Uint("agent-uid", 0, "the uid that owns the Agent's socket")
	flag.Parse()
	if (*listen == "") == (*listenRange == "") || *agentSocket == "" {
		fmt.Fprintln(os.Stderr, "usage: ingressrelay (--listen <host:port> | --listen-range <host:lo-hi>) --agent-socket <path> --agent-uid <uid>")
		os.Exit(2)
	}
	addrs, err := listenAddresses(*listen, *listenRange)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ingressrelay:", err)
		os.Exit(2)
	}
	if err := ingressrelay.CheckRelayUser(uint32(os.Getuid()), uint32(*agentUID)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	conn, err := ingressrelay.ConnectAgent(*agentSocket, uint32(*agentUID))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ingressrelay: agent socket:", err)
		os.Exit(1)
	}
	// One port that cannot be bound is named and skipped; the others are still served.
	var listeners []net.Listener
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ingressrelay: cannot listen on %s: %v; the other ports are still served\n", addr, err)
			continue
		}
		listeners = append(listeners, ln)
	}
	if len(listeners) == 0 {
		fmt.Fprintln(os.Stderr, "ingressrelay: no port could be bound")
		os.Exit(1)
	}
	relay := ingressrelay.Attach(conn, ingressrelay.DefaultLimits())
	// LH34: when the Agent's link ends the relay accepts nothing more, so it exits and its
	// supervisor starts a fresh relay with a new link. The Agent ends a second relay's link at
	// once, because only one relay holds the link: that is the usual reason for an early end.
	go func() {
		<-relay.Lost()
		fmt.Fprintln(os.Stderr, "ingressrelay: the Agent's link ended, so this relay exits. If it never got a line, the Agent refused it: the Agent takes one relay link at a time, and another relay holds it.")
		os.Exit(1)
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func(ln net.Listener) { errs <- relay.Serve(ctx, ln) }(ln)
	}
	for range listeners {
		if err := <-errs; err != nil {
			fmt.Fprintln(os.Stderr, "ingressrelay:", err)
			os.Exit(1)
		}
	}
}
