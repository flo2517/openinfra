package gateway

import (
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSNILoopbackLoad measures what one listener admits on loopback. It runs only when
// OPENINFRA_SNI_LOAD=1: it is a measurement of this machine, not a test of the rules. Callers use
// their own loopback addresses (127.0.0.2 to 127.0.0.9), so one source's limit does not stand in the
// way of the total. The figures it logs are the ceiling of this machine, not a production figure.
func TestSNILoopbackLoad(t *testing.T) {
	if testing.Short() || !envIs("OPENINFRA_SNI_LOAD", "1") {
		t.Skip("set OPENINFRA_SNI_LOAD=1 to measure the listener on loopback")
	}
	clk := &clock{now: time.Now()}
	cfg := SNIConfig{MaxNewPerSecond: 1 << 20, MaxNewPerSecondPerSource: 1 << 20, MaxNewPerSecondPerWidePrefix: 1 << 20,
		MaxConns: 2048, MaxConnsPerSource: 2048, MaxConnsPerName: 2048, MaxConnsPerWidePrefix: 2048}
	if envIs("OPENINFRA_SNI_LOAD_DEFAULTS", "1") {
		cfg = SNIConfig{} // the production defaults: the rates and places a real listener has
	}
	l := startSNI(t, cfg)
	rep := startSNIReplica(t, "load.example.test")
	if err := l.SetRoute("load.example.test", sniGateway(t, rep, clk)); err != nil {
		t.Fatal(err)
	}
	const workers, seconds = 32, 10
	var ok, refused, failed atomic.Int64
	var mu sync.Mutex
	var lat []time.Duration
	stop := time.Now().Add(seconds * time.Second)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(2+w%8))}}
			for time.Now().Before(stop) {
				start := time.Now()
				c, err := d.Dial("tcp", l.Addr().String())
				if err != nil {
					failed.Add(1)
					continue
				}
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write(clientHelloFor("load.example.test")); err != nil {
					failed.Add(1)
					c.Close()
					continue
				}
				buf := make([]byte, 64)
				if _, err := io.ReadAtLeast(c, buf, 1); err != nil {
					refused.Add(1)
				} else {
					ok.Add(1)
					mu.Lock()
					lat = append(lat, time.Since(start))
					mu.Unlock()
				}
				c.Close()
			}
		}(w)
	}
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(float64(len(lat)-1)*p)]
	}
	t.Logf("%s", fmt.Sprintf("served %d, refused %d, failed %d in %ds: %.0f served a second; latency p50 %v p99 %v",
		ok.Load(), refused.Load(), failed.Load(), seconds, float64(ok.Load())/seconds, pct(0.50), pct(0.99)))
	// A run that serves nothing measured nothing: fail rather than report a pass.
	if ok.Load() == 0 {
		t.Fatalf("no connection was served (refused %d, failed %d): the measurement is void", refused.Load(), failed.Load())
	}
}

func envIs(key, want string) bool {
	return os.Getenv(key) == want
}
