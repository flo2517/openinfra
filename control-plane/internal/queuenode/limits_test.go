package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// selfSignedTLS is a throwaway server config for the listener tests (the handshake itself is not under test).
func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: pki.CurvePreferences(),
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
}

func listenLimited(t *testing.T, lim ConnLimits) *limitListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newLimitListener(ln, selfSignedTLS(t), lim)
	t.Cleanup(func() { _ = l.Close() })
	go func() { // drain the accepted connections, as gRPC would
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return l
}

// closedWithin reports whether the server closes a silent connection within d.
func closedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	return err == io.EOF || (err != nil && !isTimeout(err))
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// A silent client is closed when its handshake time runs out, not left to hold a slot.
func TestSilentClientIsClosedAtTheHandshakeDeadline(t *testing.T) {
	l := listenLimited(t, ConnLimits{Total: 4, PerSource: 4, Handshake: 200 * time.Millisecond})
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !closedWithin(c, 2*time.Second) {
		t.Fatal("a client that never finishes the handshake was not closed")
	}
}

// Over the limit per source or in total, a new connection is closed at once; a slot comes back when one closes.
func TestConnectionLimitsRefuseTheExtraAndFreeTheSlot(t *testing.T) {
	l := listenLimited(t, ConnLimits{Total: 2, PerSource: 2, Handshake: 5 * time.Second})
	addr := l.Addr().String()
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	third, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if !closedWithin(third, time.Second) {
		t.Fatal("a connection over the limit was not closed")
	}
	// Free one slot by closing a held connection: the gate counts it out after the handshake stage.
	_ = held[0].Close()
	time.Sleep(50 * time.Millisecond)
	fourth, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fourth.Close()
	if closedWithin(fourth, 300*time.Millisecond) {
		t.Fatal("a freed slot was not given back")
	}
}

// Under load, the gate never lets more than Total connections be open at once.
func TestConnectionGateHoldsItsLimitUnderLoad(t *testing.T) {
	const total = 16
	g := &connGate{limits: ConnLimits{Total: total, PerSource: total}.withDefaults()}
	var open, peak atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 500; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			src := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}[i%3]
			for k := 0; k < 200; k++ {
				if g.acquire(src) {
					n := open.Add(1)
					for {
						p := peak.Load()
						if n <= p || peak.CompareAndSwap(p, n) {
							break
						}
					}
					open.Add(-1)
					g.release(src)
				}
			}
		}(i)
	}
	wg.Wait()
	if peak.Load() > total {
		t.Fatalf("peak %d open connections, limit %d", peak.Load(), total)
	}
	if g.total != 0 || len(g.perSrc) != 0 {
		t.Fatalf("slots leaked: total %d, sources %v", g.total, g.perSrc)
	}
}

// ReplicaCertificate is limited per node; the answers after the limit are refused, not served.
func TestReplicaCertificateIsRateLimited(t *testing.T) {
	f := newFixture(t)
	refused := 0
	for i := 0; i < replicaCertPerNodePerMinute+5; i++ {
		_, err := f.node.doReplicaCertificate()
		if status.Code(err) == codes.ResourceExhausted {
			refused++
		}
	}
	if refused != 5 {
		t.Fatalf("%d requests refused, want 5 (the ones past the per-minute limit)", refused)
	}
}
