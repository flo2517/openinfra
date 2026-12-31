package faucet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

type fakeFunder struct {
	mu    sync.Mutex
	calls []uint64
	err   error
}

func (f *fakeFunder) TransferConfirmed(_ context.Context, _ [32]byte, amount uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.calls = append(f.calls, amount)
	return nil
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newFaucet(t *testing.T, funder Funder, clock *fakeClock) *Faucet {
	t.Helper()
	f, err := New(funder, Config{PerRequest: 100, DailyLimit: 250, GlobalDailyLimit: 1000}, clock.now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

func addr(b byte) [32]byte {
	var a [32]byte
	a[0] = b
	return a
}

func TestGrantStopsAtTheDailyLimit(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	funder := &fakeFunder{}
	f := newFaucet(t, funder, clock)

	for i := 0; i < 2; i++ {
		if _, err := f.Grant(context.Background(), addr(1)); err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	// 200 granted, 100 more would exceed the 250 limit.
	if _, err := f.Grant(context.Background(), addr(1)); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("third grant error = %v, want ErrQuotaExceeded", err)
	}
	if len(funder.calls) != 2 {
		t.Fatalf("funder called %d times, want 2", len(funder.calls))
	}
}

func TestQuotaIsPerAddress(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	f := newFaucet(t, &fakeFunder{}, clock)
	for i := 0; i < 2; i++ {
		if _, err := f.Grant(context.Background(), addr(1)); err != nil {
			t.Fatalf("address 1 grant %d: %v", i, err)
		}
	}
	if _, err := f.Grant(context.Background(), addr(2)); err != nil {
		t.Fatalf("address 2 must have its own quota: %v", err)
	}
}

func TestQuotaResetsOnTheNextUTCDay(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 23, 59, 0, 0, time.UTC)}
	f := newFaucet(t, &fakeFunder{}, clock)
	for i := 0; i < 2; i++ {
		if _, err := f.Grant(context.Background(), addr(1)); err != nil {
			t.Fatalf("day one grant %d: %v", i, err)
		}
	}
	clock.t = time.Date(2026, 12, 22, 0, 1, 0, 0, time.UTC)
	if _, err := f.Grant(context.Background(), addr(1)); err != nil {
		t.Fatalf("grant after midnight UTC must succeed: %v", err)
	}
}

func TestFailedTransferDoesNotUseTheQuota(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	funder := &fakeFunder{err: fmt.Errorf("%w: node unreachable", blockchainbridge.ErrTransferNotSent)}
	f := newFaucet(t, funder, clock)

	if _, err := f.Grant(context.Background(), addr(1)); err == nil {
		t.Fatal("a failed transfer must return an error")
	}
	funder.err = nil
	for i := 0; i < 2; i++ {
		if _, err := f.Grant(context.Background(), addr(1)); err != nil {
			t.Fatalf("grant %d after a failed transfer: %v", i, err)
		}
	}
}

func TestNewRejectsBadConfiguration(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	if _, err := New(nil, Config{PerRequest: 1, DailyLimit: 1}, clock.now); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil funder: %v", err)
	}
	if _, err := New(&fakeFunder{}, Config{PerRequest: 0, DailyLimit: 1}, clock.now); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero per-request: %v", err)
	}
	if _, err := New(&fakeFunder{}, Config{PerRequest: 5, DailyLimit: 4}, clock.now); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("limit below one request: %v", err)
	}
	negative := Config{PerRequest: 1, DailyLimit: 1, GlobalDailyLimit: 1, TransferTimeout: -time.Second}
	if _, err := New(&fakeFunder{}, negative, clock.now); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative time limit: %v", err)
	}
}

func TestParseAddress(t *testing.T) {
	good := strings.Repeat("ab", 32)
	if _, err := ParseAddress("0x" + good); err != nil {
		t.Fatalf("0x-prefixed address: %v", err)
	}
	if _, err := ParseAddress(good); err != nil {
		t.Fatalf("bare address: %v", err)
	}
	if _, err := ParseAddress(strings.Repeat("ab", 31)); err == nil {
		t.Fatal("a short address must be rejected")
	}
	if _, err := ParseAddress(strings.Repeat("zz", 32)); err == nil {
		t.Fatal("a non-hex address must be rejected")
	}
}

func jsonRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/faucet", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// What another website's page can make a browser post without asking first.
func TestHandlerRefusesABodyNotDeclaredAsJSON(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	funder := &fakeFunder{}
	h := Handler(newFaucet(t, funder, clock))
	for _, kind := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		req := jsonRequest(`{"address":"` + strings.Repeat("ab", 32) + `"}`)
		req.Header.Set("Content-Type", kind)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("%q: status = %d, want 415", kind, rec.Code)
		}
	}
	if len(funder.calls) != 0 {
		t.Fatal("a refused request was paid")
	}
}

func TestHandlerStatusCodes(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	h := Handler(newFaucet(t, &fakeFunder{}, clock))
	good := `{"address":"` + strings.Repeat("ab", 32) + `"}`

	cases := []struct {
		name   string
		method string
		body   string
		want   int
	}{
		{"grant", http.MethodPost, good, http.StatusOK},
		{"get is refused", http.MethodGet, "", http.StatusMethodNotAllowed},
		{"bad json", http.MethodPost, "{", http.StatusBadRequest},
		{"bad address", http.MethodPost, `{"address":"12"}`, http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, "/faucet", strings.NewReader(c.body))
			req.Header.Set("Content-Type", "application/json; charset=utf-8")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, c.want, rec.Body.String())
			}
		})
	}

	// Second and third grants for the same address: 200 then 429.
	req := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, jsonRequest(good))
		return rec
	}
	req()
	if rec := req(); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the daily limit: status = %d, want 429", rec.Code)
	}
}

func TestGlobalDailyLimitCapsAllAddresses(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	f, err := New(&fakeFunder{}, Config{PerRequest: 100, DailyLimit: 200, GlobalDailyLimit: 300}, clock.now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := byte(1); i <= 3; i++ {
		if _, err := f.Grant(context.Background(), addr(i)); err != nil {
			t.Fatalf("address %d within the global cap: %v", i, err)
		}
	}
	// Each address is far under its own quota, but the faucet total is 300.
	if _, err := f.Grant(context.Background(), addr(4)); !errors.Is(err, ErrGlobalQuotaExceeded) {
		t.Fatalf("fourth address error = %v, want ErrGlobalQuotaExceeded", err)
	}
}

func TestGlobalDailyLimitResetsOnTheNextUTCDay(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	f, err := New(&fakeFunder{}, Config{PerRequest: 100, DailyLimit: 200, GlobalDailyLimit: 100}, clock.now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := f.Grant(context.Background(), addr(1)); err != nil {
		t.Fatalf("first grant: %v", err)
	}
	if _, err := f.Grant(context.Background(), addr(2)); !errors.Is(err, ErrGlobalQuotaExceeded) {
		t.Fatalf("second grant error = %v, want ErrGlobalQuotaExceeded", err)
	}
	clock.t = time.Date(2026, 12, 22, 0, 1, 0, 0, time.UTC)
	if _, err := f.Grant(context.Background(), addr(2)); err != nil {
		t.Fatalf("grant after midnight UTC must succeed: %v", err)
	}
}

func TestNewRejectsGlobalLimitBelowOneRequest(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	if _, err := New(&fakeFunder{}, Config{PerRequest: 5, DailyLimit: 5, GlobalDailyLimit: 4}, clock.now); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("global limit below one request: %v", err)
	}
}
