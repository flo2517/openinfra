package providerkey

import (
	"path/filepath"
	"sync"
	"testing"
)

// Parallel first sights of different providers keep every pin.
func TestParallelFirstSightsKeepEveryPin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	var genesis [32]byte
	genesis[0] = 1
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			provider := make([]byte, 32)
			provider[0] = byte(i + 1)
			pub := make([]byte, 1984)
			pub[0] = byte(i + 1)
			errs <- CheckPin(path, genesis, provider, 0, pub, false)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("first sight: %v", err)
		}
	}
	file, found, err := readPin(path)
	if err != nil || !found || len(file.Pins) != 16 {
		t.Fatalf("want 16 pins, got %d (found=%v err=%v)", len(file.Pins), found, err)
	}
}
