package blockchainbridge

import (
	"context"
	"sync"
	"testing"
	"time"
)

// Waiters get the lock in arrival order.
func TestFairLockHandsOverInArrivalOrder(t *testing.T) {
	var l fairLock
	if err := l.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var order []int
	var wg sync.WaitGroup
	for i := 1; i <= 5; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := l.acquire(context.Background()); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
			l.Unlock()
		}(i)
		// Let each goroutine join the line before the next one starts.
		for {
			l.mu.Lock()
			n := len(l.waiters)
			l.mu.Unlock()
			if n == i {
				break
			}
			time.Sleep(time.Millisecond)
		}
	}
	l.Unlock()
	wg.Wait()
	for i, got := range order {
		if got != i+1 {
			t.Fatalf("order %v, want 1..5 in arrival order", order)
		}
	}
}

// A caller whose context ends leaves the line without the lock, and the
// lock still reaches the next caller.
func TestFairLockCancelledWaiterLeavesTheLine(t *testing.T) {
	var l fairLock
	if err := l.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.acquire(ctx) }()
	waitForWaiters(t, &l, 1)
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("cancelled acquire = %v, want context.Canceled", err)
	}
	waitForWaiters(t, &l, 0)
	l.Unlock()
	if err := l.acquire(context.Background()); err != nil {
		t.Fatalf("the lock is not free after the cancelled waiter left: %v", err)
	}
	l.Unlock()
}

// A full line refuses at once; nothing is queued and the lock is untouched.
func TestFairLockRefusesWhenTheLineIsFull(t *testing.T) {
	var l fairLock
	if err := l.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < maxRegistrarWaiters; i++ {
		go func() { _ = l.acquire(ctx) }()
	}
	waitForWaiters(t, &l, maxRegistrarWaiters)
	if err := l.acquire(context.Background()); err != ErrRegistrarBusy {
		t.Fatalf("acquire on a full line = %v, want ErrRegistrarBusy", err)
	}
	cancel()
	waitForWaiters(t, &l, 0)
	l.Unlock()
}

func waitForWaiters(t *testing.T, l *fairLock, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		n := len(l.waiters)
		l.mu.Unlock()
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d waiters, want %d", n, want)
		}
		time.Sleep(time.Millisecond)
	}
}
