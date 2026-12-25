package gateway

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Local proof: a real TLS handshake passes through the SNI listener by server name. A TLS server
// with the customer's certificate is the backend; openssl s_client verifies that certificate
// through the listener with the test CA. After the route is withdrawn, the handshake fails.
func TestRealTLSHandshakePassesThroughBySNI(t *testing.T) {
	dir := os.Getenv("PROOF_DIR")
	if dir == "" {
		t.Skip("PROOF_DIR not set")
	}
	const name = "proof6039.example"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backend := ln.Addr().String()
	ln.Close()
	srv := exec.Command("openssl", "s_server", "-accept", backend[strings.LastIndex(backend, ":")+1:],
		"-cert", dir+"/cert-"+name+".pem", "-key", dir+"/key-"+name+".pem", "-www", "-quiet")
	srv.Stdin = nil
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
	port := backend[strings.LastIndex(backend, ":")+1:]
	back := "127.0.0.1:" + port
	ready := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", back, 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(ready) {
			t.Fatal("the TLS backend did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0",
		Group: []uint64{1}, Endpoints: map[uint64]string{1: back}, Quorum: 1, Now: clk.Now,
		AllowLoopbackEndpoints: true, AllowedObservers: []string{"obs-1"}})
	if err != nil {
		t.Fatal(err)
	}
	observe(g, 1, true, 1, clk)
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute(name, g); err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	host, lport, _ := net.SplitHostPort(addr)
	_ = host
	client := func(sni string) (string, error) {
		cmd := exec.Command("openssl", "s_client", "-connect", "127.0.0.1:"+lport, "-servername", sni,
			"-CAfile", "/tmp/res109/ca.crt", "-verify_hostname", sni, "-verify_return_error", "-brief")
		cmd.Stdin = strings.NewReader("GET / HTTP/1.0\r\n\r\n")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := client(name)
	if err != nil || !strings.Contains(out, "Verification: OK") {
		t.Fatalf("handshake through the listener: err %v\n%s", err, out)
	}
	if closed := l.RemoveRoute(name); closed != 0 {
		t.Logf("withdrawal closed %d open connections", closed)
	}
	if out, err := client(name); err == nil && strings.Contains(out, "Verification: OK") {
		t.Fatalf("a withdrawn name still completes a handshake:\n%s", out)
	}
}
