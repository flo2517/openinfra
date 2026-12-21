package faucet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// funderFunc adapts a function to the Funder interface.
type funderFunc func(ctx context.Context) error

func (f funderFunc) TransferConfirmed(ctx context.Context, _ [32]byte, _ uint64) error {
	return f(ctx)
}

var testDay = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func oneGrantFaucet(t *testing.T, funder Funder, cfg Config, now func() time.Time) *Faucet {
	t.Helper()
	cfg.PerRequest, cfg.DailyLimit, cfg.GlobalDailyLimit = 100, 100, 1000
	f, err := New(funder, cfg, now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

func TestUnknownOutcomeKeepsTheQuota(t *testing.T) {
	calls := 0
	f := oneGrantFaucet(t, funderFunc(func(context.Context) error {
		calls++
		return errors.New("connection reset")
	}), Config{}, func() time.Time { return testDay })

	if _, err := f.Grant(context.Background(), addr(1)); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("error = %v, want ErrUnconfirmed", err)
	}
	if _, err := f.Grant(context.Background(), addr(1)); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("second grant error = %v, want ErrQuotaExceeded", err)
	}
	if calls != 1 {
		t.Fatalf("funder called %d times, want 1", calls)
	}
	if f.globalUsed != 100 {
		t.Fatalf("global total = %d, want 100", f.globalUsed)
	}
}

func TestStartedTransferOutlivesTheCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := oneGrantFaucet(t, funderFunc(func(transferCtx context.Context) error {
		cancel()
		if _, ok := transferCtx.Deadline(); !ok {
			t.Error("the transfer must have its own deadline")
		}
		return transferCtx.Err()
	}), Config{}, func() time.Time { return testDay })

	if _, err := f.Grant(ctx, addr(1)); err != nil {
		t.Fatalf("grant: %v", err)
	}
}

func TestTransferTimeLimitKeepsTheQuota(t *testing.T) {
	f := oneGrantFaucet(t, funderFunc(func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}), Config{TransferTimeout: 20 * time.Millisecond}, func() time.Time { return testDay })

	if _, err := f.Grant(context.Background(), addr(1)); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("error = %v, want ErrUnconfirmed", err)
	}
	if f.globalUsed != 100 {
		t.Fatalf("global total = %d, want 100", f.globalUsed)
	}
}

// blockedFaucet has one transfer running until release is closed.
func blockedFaucet(t *testing.T, cfg Config) (f *Faucet, release chan struct{}, first chan error) {
	t.Helper()
	started := make(chan struct{}, 8)
	release, first = make(chan struct{}), make(chan error, 1)
	f = oneGrantFaucet(t, funderFunc(func(context.Context) error {
		started <- struct{}{}
		<-release
		return nil
	}), cfg, func() time.Time { return testDay })
	go func() {
		_, err := f.Grant(context.Background(), addr(1))
		first <- err
	}()
	<-started
	return f, release, first
}

func TestWaitingTooLongChargesNothing(t *testing.T) {
	f, release, first := blockedFaucet(t, Config{QueueTimeout: 20 * time.Millisecond})

	if _, err := f.Grant(context.Background(), addr(2)); !errors.Is(err, ErrBusy) {
		t.Fatalf("error = %v, want ErrBusy", err)
	}
	rec := httptest.NewRecorder()
	body := `{"address":"` + strings.Repeat("cd", 32) + `"}`
	Handler(f).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/faucet", strings.NewReader(body)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	// A caller over its quota is refused without waiting.
	if _, err := f.Grant(context.Background(), addr(1)); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("over quota error = %v, want ErrQuotaExceeded", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first grant: %v", err)
	}
	if f.globalUsed != 100 {
		t.Fatalf("global total = %d, want 100", f.globalUsed)
	}
}

func TestLeavingWhileWaitingChargesNothing(t *testing.T) {
	f, release, first := blockedFaucet(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := f.Grant(ctx, addr(2)); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first grant: %v", err)
	}
	if f.globalUsed != 100 {
		t.Fatalf("global total = %d, want 100", f.globalUsed)
	}
}

func TestLateRefundLeavesTheNewDayAlone(t *testing.T) {
	now := testDay
	var f *Faucet
	f = oneGrantFaucet(t, funderFunc(func(context.Context) error {
		now = testDay.Add(24 * time.Hour)
		// Another request rolls the counters over during the transfer.
		if err := f.checkQuota("other"); err != nil {
			t.Errorf("checkQuota: %v", err)
		}
		return fmt.Errorf("%w: rejected", blockchainbridge.ErrTransferNotSent)
	}), Config{}, func() time.Time { return now })

	if _, err := f.Grant(context.Background(), addr(1)); !errors.Is(err, blockchainbridge.ErrTransferNotSent) {
		t.Fatalf("error = %v, want ErrTransferNotSent", err)
	}
	if f.globalUsed != 0 || len(f.granted) != 0 {
		t.Fatalf("counters = %d %v, want empty", f.globalUsed, f.granted)
	}
}

func TestHandlerReportsTransferOutcomes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"not sent", fmt.Errorf("%w: rejected", blockchainbridge.ErrTransferNotSent), http.StatusBadGateway},
		{"unknown", errors.New("timeout"), http.StatusGatewayTimeout},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := oneGrantFaucet(t, funderFunc(func(context.Context) error { return c.err }), Config{}, nil)
			rec := httptest.NewRecorder()
			body := `{"address":"` + strings.Repeat("ab", 32) + `"}`
			Handler(f).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/faucet", strings.NewReader(body)))
			if rec.Code != c.want {
				t.Fatalf("status = %d, want %d", rec.Code, c.want)
			}
		})
	}
}
