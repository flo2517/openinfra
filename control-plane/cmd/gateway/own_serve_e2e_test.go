package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// helloFor is a TLS ClientHello record that names one server, as a browser sends it.
func helloFor(name string) []byte {
	host := []byte(name)
	sn := []byte{0x00, byte(len(host) >> 8), byte(len(host))}
	sn = append(sn, host...)
	list := append([]byte{byte(len(sn) >> 8), byte(len(sn))}, sn...)
	ext := []byte{0x00, 0x00, byte(len(list) >> 8), byte(len(list))}
	ext = append(ext, list...)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)                   // no session id
	body = append(body, 0x00, 0x02, 0x13, 0x01) // one cipher suite
	body = append(body, 0x01, 0x00)             // no compression
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// startAgent is the container's test server: it takes the gateway's signed opening (a 73-byte
// head, a nonce it sends, a 64-byte signature), then answers the hello's first five bytes with
// its name and echoes the rest.
func startAgent(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				head := make([]byte, 73)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				if _, err := c.Write(make([]byte, 32)); err != nil {
					return
				}
				sig := make([]byte, 64)
				if _, err := io.ReadFull(c, sig); err != nil {
					return
				}
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				_, _ = c.Write(append([]byte("agent:"), hdr...))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestOwnNameFromTheCommandReachesTheAgentAndIsRefusedAfterWithdrawal builds the command as its
// main does, with an own-domain name whose only lease is an own-domain lease. A real hello for the
// name, sent to the loopback SNI listener, reaches the Agent; after the lease ends, a new hello is
// refused and the open connection is cut.
func TestOwnNameFromTheCommandReachesTheAgentAndIsRefusedAfterWithdrawal(t *testing.T) {
	t.Run("no group", func(t *testing.T) { runOwnNameEndToEnd(t, true) })
	// DN73: the lease is already in the group and also declares its own name.
	t.Run("lease also in the group", func(t *testing.T) { runOwnNameEndToEnd(t, false) })
}

func runOwnNameEndToEnd(t *testing.T, noGroup bool) {
	agent := startAgent(t)
	f := newOwnFixtureAt(t, agent, noGroup)
	const name = "shop.example.com"
	_, portText, _ := net.SplitHostPort(agent)
	port, _ := strconv.ParseUint(portText, 10, 16)
	if code := f.post(t, name, uint16(port), 1, 1500); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d, want 204", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := f.app.ownRoute.builder.Refresh(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- f.app.sni.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-served })
	deadline := time.Now().Add(2 * time.Second)
	for f.app.sni.Addr() == nil {
		if time.Now().After(deadline) {
			t.Fatal("the SNI listener did not start")
		}
		time.Sleep(time.Millisecond)
	}
	addr := f.app.sni.Addr().String()

	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	raw := helloFor(name)
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := io.ReadAtLeast(c, buf, 1); err != nil || !strings.HasPrefix(string(buf[:n]), "agent:") {
		t.Fatalf("the name did not reach the Agent: got %q, %v", buf[:n], err)
	}

	// The lease ends: the next sweep withdraws the name and cuts the open connection.
	f.chain.ended = true
	f.app.own.Sweep(ctx)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("the withdrawn name's connection is still open")
	}
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write(helloFor(name)); err != nil {
		t.Fatal(err)
	}
	if n, err := io.ReadAtLeast(c2, buf, 1); err == nil {
		t.Fatalf("a withdrawn name got an answer: %q", buf[:n])
	}
}
