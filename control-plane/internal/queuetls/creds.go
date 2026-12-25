package queuetls

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
)

// RecheckInterval is how often an open connection's peer certificate is checked again (ADR-084 Amendment 3,
// QG103). It is a placeholder until the design sets it before the first real network.
const RecheckInterval = time.Minute

// Credentials is gRPC transport credentials over TLS 1.3 that checks the peer's replica certificate on
// connecting (Check) and again at an interval while the connection is open (Watch). A failed check closes
// the connection, so gRPC redials and the new handshake is checked from the start.
type Credentials struct {
	leaf     *tls.Certificate
	e        Expect
	interval time.Duration
}

// NewCredentials returns the credentials for a dialing replica (leaf set) or a producer (leaf nil).
func NewCredentials(leaf *tls.Certificate, e Expect, interval time.Duration) *Credentials {
	if interval <= 0 {
		interval = RecheckInterval
	}
	return &Credentials{leaf: leaf, e: e, interval: interval}
}

// ClientHandshake performs the TLS 1.3 handshake, checks the peer, and starts the interval check.
func (c *Credentials) ClientHandshake(ctx context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	tc := tls.Client(raw, ClientConfig(c.leaf, c.e))
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, nil, err
	}
	raws := peerRaw(tc.ConnectionState())
	_, notAfter, err := Check(raws, c.e)
	if err != nil {
		tc.Close()
		return nil, nil, err
	}
	done := make(chan struct{})
	go Watch(done, c.interval, notAfter, c.e.Now,
		func() error {
			_, _, err := Check(raws, c.e)
			return err
		},
		func(error) { tc.Close() })
	return &watchedConn{Conn: tc, done: done}, credentials.TLSInfo{
		State:          tc.ConnectionState(),
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
	}, nil
}

// ServerHandshake is the listener's side. The node's listener uses tls.NewListener, so gRPC does not call this
// on the node; it exists so the type satisfies the interface.
func (c *Credentials) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	tc := tls.Server(raw, ServerConfig(*c.leaf, c.e))
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil, nil, err
	}
	return tc, credentials.TLSInfo{State: tc.ConnectionState(),
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity}}, nil
}

// Info names the protocol.
func (c *Credentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "tls", SecurityVersion: "1.3"}
}

// Clone returns the same credentials.
func (c *Credentials) Clone() credentials.TransportCredentials { return c }

// OverrideServerName is unused: the peer is named by its replica certificate, not by its host name.
func (c *Credentials) OverrideServerName(string) error { return nil }

// watchedConn stops the interval check when the connection closes.
type watchedConn struct {
	*tls.Conn
	done chan struct{}
	stop sync.Once
}

// Close ends the connection and its interval check.
func (w *watchedConn) Close() error {
	w.stop.Do(func() { close(w.done) })
	return w.Conn.Close()
}

func peerRaw(st tls.ConnectionState) [][]byte {
	out := make([][]byte, 0, len(st.PeerCertificates))
	for _, c := range st.PeerCertificates {
		out = append(out, c.Raw)
	}
	return out
}
