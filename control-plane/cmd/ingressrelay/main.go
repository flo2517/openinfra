// Command ingressrelay is the relay of ADR-069 Amendment 5. It is off unless started, and it
// listens on one configured address (never a wildcard). It takes its table from the Agent over
// a local socket and holds no provider key and no Docker access.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/openinfra/network/internal/ingressrelay"
)

func main() {
	listen := flag.String("listen", "", "the published address P (host:port); never a wildcard")
	agentSocket := flag.String("agent-socket", "", "the Agent's local socket")
	agentUID := flag.Uint("agent-uid", 0, "the uid that owns the Agent's socket")
	flag.Parse()
	if *listen == "" || *agentSocket == "" {
		fmt.Fprintln(os.Stderr, "usage: ingressrelay --listen <host:port> --agent-socket <path> --agent-uid <uid>")
		os.Exit(2)
	}
	host, port, err := net.SplitHostPort(*listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ingressrelay: --listen:", err)
		os.Exit(2)
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		fmt.Fprintln(os.Stderr, "ingressrelay: --listen must name one address, not a wildcard")
		os.Exit(2)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		fmt.Fprintln(os.Stderr, "ingressrelay: --listen port:", err)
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
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ingressrelay: listen:", err)
		os.Exit(1)
	}
	relay := ingressrelay.Attach(conn, ingressrelay.DefaultLimits())
	// LH34: when the Agent's link ends the relay accepts nothing more, so it exits and its
	// supervisor starts a fresh relay with a new link.
	go func() {
		<-relay.Lost()
		fmt.Fprintln(os.Stderr, "ingressrelay: the Agent's link ended; exiting so the supervisor restarts the relay")
		os.Exit(1)
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := relay.Serve(ctx, ln); err != nil {
		fmt.Fprintln(os.Stderr, "ingressrelay:", err)
		os.Exit(1)
	}
	relay.CloseAll()
}
