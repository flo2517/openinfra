package queuenode

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A provider whose read hangs does not hold up another provider's read.
func TestPresentCacheAHungProviderDoesNotHoldUpAnother(t *testing.T) {
	var c presentCache
	var a, b [32]byte
	a[0], b[0] = 1, 2
	release := make(chan struct{})
	defer close(release)
	hang := func(context.Context, [32]byte) ([32]byte, error) { <-release; return [32]byte{}, errors.New("late") }
	answer := func(context.Context, [32]byte) ([32]byte, error) { return [32]byte{7}, nil }
	now := time.Unix(3000, 0)

	go func() { _, _ = c.get(context.Background(), now, a, hang) }()
	done := make(chan error, 1)
	go func() {
		key, err := c.get(context.Background(), now, b, answer)
		if err == nil && key[0] != 7 {
			err = errors.New("wrong key")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("provider B: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("provider B waited for provider A's read")
	}
}

// While a read is due and hanging, a fresh key is served at once.
func TestPresentCacheAFreshKeyIsServedDuringAHang(t *testing.T) {
	var c presentCache
	var p [32]byte
	p[0] = 1
	ok := func(context.Context, [32]byte) ([32]byte, error) { return [32]byte{9}, nil }
	release := make(chan struct{})
	defer close(release)
	hang := func(context.Context, [32]byte) ([32]byte, error) { <-release; return [32]byte{}, errors.New("late") }
	now := time.Unix(4000, 0)
	if _, err := c.get(context.Background(), now, p, ok); err != nil {
		t.Fatal(err)
	}
	now = now.Add(presentRefreshEvery)
	key, err := c.get(context.Background(), now, p, hang)
	if err != nil || key[0] != 9 {
		t.Fatalf("fresh key during a hang: key=%v err=%v", key[0], err)
	}
}

// A hundred callers that need a read cause one read, and all get its key.
func TestPresentCacheOneReadServesManyCallers(t *testing.T) {
	var c presentCache
	var p [32]byte
	p[0] = 1
	var reads atomic.Int32
	release := make(chan struct{})
	read := func(context.Context, [32]byte) ([32]byte, error) {
		reads.Add(1)
		<-release
		return [32]byte{5}, nil
	}
	now := time.Unix(5000, 0)
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key, err := c.get(context.Background(), now, p, read)
			if err == nil && key[0] != 5 {
				err = errors.New("wrong key")
			}
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("100 callers caused %d reads, want 1", n)
	}
}

// A caller that leaves stops its own wait only: the read goes on and stores the key for the next caller.
func TestPresentCacheACallerThatLeavesDoesNotCancelTheRead(t *testing.T) {
	var c presentCache
	var p [32]byte
	p[0] = 1
	var reads atomic.Int32
	release := make(chan struct{})
	read := func(ctx context.Context, _ [32]byte) ([32]byte, error) {
		reads.Add(1)
		select {
		case <-release:
			return [32]byte{5}, nil
		case <-ctx.Done():
			return [32]byte{}, ctx.Err()
		}
	}
	now := time.Unix(6000, 0)
	leaving, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.get(leaving, now, p, read)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; err == nil {
		t.Fatal("a caller that left got a key")
	}
	close(release)
	time.Sleep(20 * time.Millisecond)
	key, err := c.get(context.Background(), now.Add(time.Second), p, read)
	if err != nil || key[0] != 5 {
		t.Fatalf("the next caller: key=%v err=%v", key[0], err)
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("reads = %d, want the one read that left callers did not cancel", n)
	}
}

// A key read more than presentMaxAge ago is refused while the chain does not answer.
func TestPresentCacheAKeyReadSixtyOneSecondsAgoIsRefused(t *testing.T) {
	var c presentCache
	var p, key [32]byte
	p[0], key[0] = 1, 9
	ok := func(context.Context, [32]byte) ([32]byte, error) { return key, nil }
	down := func(context.Context, [32]byte) ([32]byte, error) { return [32]byte{}, errors.New("down") }
	now := time.Unix(7000, 0)
	if _, err := c.get(context.Background(), now, p, ok); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Second)
	if _, err := c.get(context.Background(), now, p, down); err == nil {
		t.Fatal("a key read 61 s ago was used")
	}
}
