package gateway

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Each customer's route has its own prober, and all of them pin in one file. Pins committed at once from
// several of them are all kept.
func TestPinsCommittedByManyRoutesAtOnceAreAllKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	const routes, each = 8, 8
	var wg sync.WaitGroup
	for r := range routes {
		store := newPinStore(path, time.Now)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range each {
				account := [32]byte{1, byte(r), byte(n)}
				if _, err := store.Commit([32]byte{9}, account, []byte{1}, []byte{2, byte(r), byte(n)}); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	f, err := newPinStore(path, time.Now).read()
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Pins) != routes*each {
		t.Fatalf("%d pins are kept, want %d", len(f.Pins), routes*each)
	}
}
