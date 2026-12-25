package main

// tcp-proxy forwards TCP connections to another address, byte for byte, so TLS stays end to end. A suite stops the
// process (SIGSTOP) to make a server accept and not answer for its callers through the proxy only, and continues it
// (SIGCONT) to let the answers through (suite 113: a Portal that is slow to one Agent and can still send it commands).

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
)

func runTCPProxy(args []string) error {
	fs := flag.NewFlagSet("tcp-proxy", flag.ContinueOnError)
	listen := fs.String("listen", "", "address to listen on")
	to := fs.String("to", "", "address to forward to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *listen == "" || *to == "" {
		return fmt.Errorf("tcp-proxy requires --listen and --to")
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	for {
		in, err := listener.Accept()
		if err != nil {
			return err
		}
		go forward(in, *to)
	}
}

func forward(in net.Conn, to string) {
	defer in.Close() //nolint:errcheck // test tool
	out, err := net.Dial("tcp", to)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tcp-proxy: %v\n", err)
		return
	}
	defer out.Close() //nolint:errcheck // test tool
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go pipe(out, in)
	go pipe(in, out)
	// Either side closing ends the connection.
	<-done
}
