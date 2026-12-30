package queuetls

import (
	"context"
	"crypto/ed25519"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// The gRPC credentials run the same check on connecting, and refuse a wrong peer at the handshake.
func TestCredentialsRefuseAWrongPeerAtTheHandshake(t *testing.T) {
	w := newWorld(t)
	leaf, err := Leaf(w.node, w.good())
	if err != nil {
		t.Fatal(err)
	}
	srvCreds := NewCredentials(&leaf, w.expect(w.provider), 0)
	dialed := w.provider
	e := w.expect(w.stranger) // the queue's set does not hold the node's provider
	e.Provider = &dialed
	cliCreds := NewCredentials(nil, e, 0)
	cliErr, srvErr := runCreds(t, srvCreds, cliCreds)
	if cliErr == nil {
		t.Fatalf("the client accepted a node outside the replica set (server: %v)", srvErr)
	}
}

// A connection whose peer loses its present key is closed by the interval check.
func TestCredentialsCloseWhenTheCheckFailsLater(t *testing.T) {
	w := newWorld(t)
	leaf, err := Leaf(w.node, w.good())
	if err != nil {
		t.Fatal(err)
	}
	var moved atomic.Bool
	e := w.expect(w.provider)
	e.PresentKey = func(p [32]byte) ([32]byte, error) {
		if moved.Load() {
			return w.stranger, nil
		}
		return p, nil
	}
	srvCreds := NewCredentials(&leaf, w.expect(w.provider), 0)
	cliCreds := NewCredentials(nil, e, 10*time.Millisecond)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		c, _, err := srvCreds.ServerHandshake(raw)
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1)
		_, _ = c.Read(buf) // hold the connection open until the client closes it
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cliCreds.ClientHandshake(context.Background(), "x", raw)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer c.Close()
	moved.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		if err != nil && !isTimeout(err) {
			return // closed by the failed recheck
		}
		if time.Now().After(deadline) {
			t.Fatal("a failed recheck did not close the connection")
		}
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func runCreds(t *testing.T, srv, cli *Credentials) (error, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		c, _, err := srv.ServerHandshake(raw)
		if c != nil {
			c.Close()
		}
		srvErr <- err
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, _, cliErr := cli.ClientHandshake(context.Background(), "x", raw)
	if c != nil {
		c.Close()
	}
	return cliErr, <-srvErr
}

var _ = ed25519.PublicKeySize
