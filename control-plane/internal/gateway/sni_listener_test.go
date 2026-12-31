package gateway

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sniReplica is a fake replica. It answers "name:" plus the first five bytes it
// receives, so a test can check the hello was passed through unchanged, then
// holds the connection until the other side closes.
type sniReplica struct {
	ln   net.Listener
	hits atomic.Int32
}

func startSNIReplica(t *testing.T, name string) *sniReplica {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &sniReplica{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.hits.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				// Read the whole record, answer with the first five bytes, then
				// echo everything after it, so a test can check a live connection.
				header := make([]byte, 5)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				body := make([]byte, int(header[3])<<8|int(header[4]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				_, _ = c.Write(append([]byte(name+":"), header...))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return r
}

// sniGateway is a route's gateway with one routable replica behind it.
func sniGateway(t *testing.T, rep *sniReplica, clk *clock) *Gateway {
	t.Helper()
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0",
		Group: []uint64{1}, Endpoints: map[uint64]string{1: rep.ln.Addr().String()},
		Quorum: 1, Now: clk.Now, AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"}})
	if err != nil {
		t.Fatal(err)
	}
	observe(g, 1, true, 1, clk)
	return g
}

func startSNI(t *testing.T, cfg SNIConfig) *SNIListener {
	t.Helper()
	cfg.Enabled = true
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	l, err := NewSNIListener(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := contextWithCancel()
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(2 * time.Second)
	for l.Addr() == nil {
		if time.Now().After(deadline) {
			t.Fatal("listener did not start")
		}
		time.Sleep(time.Millisecond)
	}
	return l
}

// sniSend writes raw to the listener and returns what comes back, or how it ended.
func sniSend(t *testing.T, addr net.Addr, raw []byte) (string, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(raw); err != nil {
		return "", err
	}
	buf := make([]byte, 64)
	n, err := io.ReadAtLeast(c, buf, 1)
	return string(buf[:n]), err
}

func TestSNIRefusesANonLoopbackAddress(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:443", ":443", "192.0.2.10:443"} {
		if _, err := NewSNIListener(SNIConfig{ListenAddr: addr}); err != ErrNotLoopback {
			t.Fatalf("%s: err = %v; want ErrNotLoopback", addr, err)
		}
	}
}

func TestSNIDoesNothingUnlessEnabled(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Serve(contextBackground()); err != ErrDisabled {
		t.Fatalf("Serve err = %v; want ErrDisabled", err)
	}
}

func TestSNIRoutesByNameAndPassesTheHelloThrough(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	b := startSNIReplica(t, "b")
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute("a.example.test", sniGateway(t, a, clk)); err != nil {
		t.Fatal(err)
	}
	if err := l.SetRoute("b.example.test", sniGateway(t, b, clk)); err != nil {
		t.Fatal(err)
	}

	rawA := clientHelloFor("a.example.test")
	got, err := sniSend(t, l.Addr(), rawA)
	if err != nil || got != "a:"+string(rawA[:5]) {
		t.Fatalf("a: got %q, %v; want the replica's answer with the hello's first five bytes", got, err)
	}
	rawB := clientHelloFor("b.example.test")
	got, err = sniSend(t, l.Addr(), rawB)
	if err != nil || got != "b:"+string(rawB[:5]) {
		t.Fatalf("b: got %q, %v", got, err)
	}
}

func TestSNIAnUnknownNameIsClosedWithNothingSent(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute("a.example.test", sniGateway(t, a, clk)); err != nil {
		t.Fatal(err)
	}
	got, err := sniSend(t, l.Addr(), clientHelloFor("nobody.example.test"))
	if err == nil || got != "" {
		t.Fatalf("unknown name: got %q, %v; want closed with nothing sent", got, err)
	}
	if a.hits.Load() != 0 {
		t.Fatal("an unknown name must not reach any replica")
	}
}

func TestSNIAMalformedHelloGetsTheSameAnswer(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute("a.example.test", sniGateway(t, a, clk)); err != nil {
		t.Fatal(err)
	}
	got, err := sniSend(t, l.Addr(), []byte("GET / HTTP/1.1\r\nHost: a.example.test\r\n\r\n"))
	if err == nil || got != "" || a.hits.Load() != 0 {
		t.Fatalf("plain HTTP: got %q, %v, hits %d; want closed, nothing sent, no replica", got, err, a.hits.Load())
	}
}

func TestSNIWithdrawalClosesLiveConnectionsAtOnce(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute("a.example.test", sniGateway(t, a, clk)); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	raw := clientHelloFor("a.example.test")
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := io.ReadAtLeast(c, buf, 1); err != nil || string(buf[:n]) != "a:"+string(raw[:5]) {
		t.Fatalf("live connection: got %q, %v", buf[:n], err)
	}

	start := time.Now()
	if closed := l.RemoveRoute("a.example.test"); closed != 1 {
		t.Fatalf("RemoveRoute closed %d connections; want 1", closed)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("the withdrawn route's connection is still open")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("withdrawal took %v to cut the connection", time.Since(start))
	}
}

// SN2 and SN5: when a source is over its share, its oldest stalled hello is
// dropped and the newcomer is kept.
func TestSNIStalledHellosAreCappedPerSource(t *testing.T) {
	l := startSNI(t, SNIConfig{HelloTimeout: 2 * time.Second, MaxHellosPerSource: 2})
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(50 * time.Millisecond)
	third, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	_ = held[0].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := held[0].Read(make([]byte, 1)); err == nil {
		t.Fatal("the oldest stalled hello was not dropped")
	}
	_ = third.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := third.Read(make([]byte, 1)); err == nil || !isTimeout(err) {
		t.Fatalf("the newcomer was not kept open: %v", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// SN1: a stalled hello ends at its deadline.
func TestSNIAHelloThatStallsEndsAtItsDeadline(t *testing.T) {
	l := startSNI(t, SNIConfig{HelloTimeout: 100 * time.Millisecond})
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{22, 3, 1}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stalled hello stayed open")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("the hello deadline took %v", time.Since(start))
	}
}

func TestSNIPerSourceConnectionCapRefusesTheSecond(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{MaxConnsPerSource: 1})
	if err := l.SetRoute("a.example.test", sniGateway(t, a, clk)); err != nil {
		t.Fatal(err)
	}
	first, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	raw := clientHelloFor("a.example.test")
	if _, err := first.Write(raw); err != nil {
		t.Fatal(err)
	}
	_ = first.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAtLeast(first, make([]byte, 64), 1); err != nil {
		t.Fatal(err)
	}

	got, err := sniSend(t, l.Addr(), raw)
	if err == nil || got != "" {
		t.Fatalf("second connection from the same source: got %q, %v; want refused", got, err)
	}
}

func contextWithCancel() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

func contextBackground() context.Context { return context.Background() }

// A connection that outlives the hello timeout keeps working: the hello deadline
// is not the connection's deadline (SN1).
func TestSNILiveConnectionOutlivesTheHelloTimeout(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{HelloTimeout: 100 * time.Millisecond})
	if err := l.SetRoute("a.example.test", sniGateway(t, a, clk)); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw := clientHelloFor("a.example.test")
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 5+len("a:"))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := c.Write([]byte("ping!")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping!" {
		t.Fatalf("after the hello timeout: got %q, %v; want the echo", got, err)
	}
}

// SN4: after the listener stops, no connection is admitted, even for a name
// that still has a route.
func TestAStoppedListenerAdmitsNothing(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l, err := NewSNIListener(SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetRoute("a.example.test", sniGateway(t, a, clk)); err != nil {
		t.Fatal(err)
	}
	l.stop()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, _, ok := l.admitRoute("a.example.test", "127.0.0.1", server); ok {
		t.Fatal("a stopped listener admitted a connection (SN4)")
	}
}

// SN4: withdrawals race with admissions under the race detector. Every
// connection that got a reply is closed once its name is withdrawn, and no
// live connection remains on a withdrawn route.
func TestWithdrawalsRacingAdmissionsLeaveNothingBehind(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	gw := sniGateway(t, a, clk)
	l := startSNI(t, SNIConfig{MaxConns: 1000, MaxConnsPerSource: 1000, MaxHellos: 1000, MaxHellosPerSource: 1000})
	if err := l.SetRoute("a.example.test", gw); err != nil {
		t.Fatal(err)
	}
	raw := clientHelloFor("a.example.test")

	stop := make(chan struct{})
	var served atomic.Int64
	var flood sync.WaitGroup
	for i := 0; i < 8; i++ {
		flood.Add(1)
		go func() {
			defer flood.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
				if err != nil {
					continue
				}
				_ = c.SetDeadline(time.Now().Add(time.Second))
				_, _ = c.Write(raw)
				if _, err := io.ReadAtLeast(c, make([]byte, 8), 1); err == nil {
					served.Add(1)
				}
				c.Close()
			}
		}()
	}
	// Withdraw and restore for 300 rounds, and for longer while no connection has been served yet: on a
	// loaded runner a hello can take longer than one window, and the race is only exercised with a served
	// connection. The 10 s cap keeps a listener that serves nothing failing, not hanging.
	started := time.Now()
	for i := 0; i < 300 || (served.Load() == 0 && time.Since(started) < 10*time.Second); i++ {
		l.RemoveRoute("a.example.test")
		_ = l.SetRoute("a.example.test", gw)
		time.Sleep(2 * time.Millisecond)
	}
	close(stop)
	flood.Wait()
	if served.Load() == 0 {
		t.Fatal("the flood admitted nothing, so the race was not exercised")
	}
	t.Logf("%d connections were served while the route was withdrawn and restored", served.Load())

	l.RemoveRoute("a.example.test")
	deadline := time.Now().Add(3 * time.Second)
	for {
		l.mu.Lock()
		live := l.live
		l.mu.Unlock()
		if live == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections remain after the final withdrawal (SN4)", live)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// SN6: a route's gateway must come from New, because New sets its limits.
func TestARouteNeedsAGatewayFromNew(t *testing.T) {
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute("a.example.test", &Gateway{}); err != ErrGatewayNotBuilt {
		t.Fatalf("err = %v; want ErrGatewayNotBuilt", err)
	}
}

// After a stop, a second Serve returns an error instead of closing everything silently.
func TestASecondServeAfterStopIsRefused(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for l.Addr() == nil {
		if time.Now().After(deadline) {
			t.Fatal("listener did not start")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("first Serve returned %v", err)
	}
	if err := l.Serve(context.Background()); err != ErrListenerStopped {
		t.Fatalf("second Serve err = %v; want ErrListenerStopped", err)
	}
}

// pipeConn returns a connection and its peer. A closed client shows as EOF on the peer.
func pipeConn(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// SN5: sixteen sources at their share hold 64 of the 128 hello slots, and a
// seventeenth source is admitted without evicting anyone.
func TestSixteenSourcesCannotFillTheHelloSlots(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		src := net.IPv4(10, 0, 0, byte(i+1)).String()
		for j := 0; j < l.cfg.MaxHellosPerSource; j++ {
			c, _ := pipeConn(t)
			if _, ok := l.admitHello(src, c); !ok {
				t.Fatalf("source %d refused at its own share", i)
			}
		}
	}
	if l.hellos != 16*l.cfg.MaxHellosPerSource {
		t.Fatalf("hellos = %d; want %d", l.hellos, 16*l.cfg.MaxHellosPerSource)
	}
	c, _ := pipeConn(t)
	if _, ok := l.admitHello("10.0.0.99", c); !ok {
		t.Fatal("a seventeenth source was refused (SN5)")
	}
}

// SN5: a source over its share drops its own oldest hello, not anyone else's.
func TestAHelloOverASourcesShareDropsThatSourcesOldest(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0", MaxHellosPerSource: 2})
	if err != nil {
		t.Fatal(err)
	}
	oldC, oldPeer := pipeConn(t)
	otherC, _ := pipeConn(t)
	l.admitHello("10.0.0.1", oldC)
	l.admitHello("10.0.0.2", otherC)
	c2, _ := pipeConn(t)
	l.admitHello("10.0.0.1", c2)
	c3, _ := pipeConn(t)
	l.admitHello("10.0.0.1", c3)

	_ = oldPeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := oldPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the source's oldest hello was not dropped")
	}
	if l.hellosBySrc["10.0.0.1"] != 2 || l.hellosBySrc["10.0.0.2"] != 1 {
		t.Fatalf("counts = %v; want 2 for the source and 1 for the other", l.hellosBySrc)
	}
}

// SN5: when the total is full, the oldest unfinished hello is dropped for the newcomer.
func TestTheOldestHelloIsDroppedWhenTheTotalIsFull(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0", MaxHellos: 2})
	if err != nil {
		t.Fatal(err)
	}
	oldC, oldPeer := pipeConn(t)
	c2, _ := pipeConn(t)
	c3, _ := pipeConn(t)
	l.admitHello("10.0.0.1", oldC)
	l.admitHello("10.0.0.2", c2)
	if _, ok := l.admitHello("10.0.0.3", c3); !ok {
		t.Fatal("the newcomer was refused while the total was full")
	}
	_ = oldPeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := oldPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the oldest hello was not dropped")
	}
	if l.hellos != 2 {
		t.Fatalf("hellos = %d; want 2", l.hellos)
	}
}

// Two Serve calls at the same time: the second is refused while the first runs.
func TestAConcurrentSecondServeIsRefused(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = l.Serve(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for l.Addr() == nil {
		if time.Now().After(deadline) {
			t.Fatal("listener did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if err := l.Serve(context.Background()); err != ErrAlreadyServing {
		t.Fatalf("second Serve err = %v; want ErrAlreadyServing", err)
	}
}

// A lease dropped while an SNI connection is open closes it at once, like a plain connection:
// the SNI path tracks its connections on the gateway, so a drop reaches them.
func TestSNILeaseDropClosesTheConnection(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	a := startSNIReplica(t, "a")
	l := startSNI(t, SNIConfig{})
	gw := sniGateway(t, a, clk)
	if err := l.SetRoute("a.example.test", gw); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	raw := clientHelloFor("a.example.test")
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := io.ReadAtLeast(c, buf, 1); err != nil || string(buf[:n]) != "a:"+string(raw[:5]) {
		t.Fatalf("live connection: got %q, %v", buf[:n], err)
	}

	start := time.Now()
	if closed := gw.Forget(1); closed != 1 {
		t.Fatalf("Forget closed %d connections; want 1", closed)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err == nil || isTimeout(err) {
		t.Fatalf("the dropped lease's SNI connection is still open (err %v)", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("the lease drop took %v to cut the connection", time.Since(start))
	}
}
