package queuequorum

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPinsCreatedOnFirstUseAndKeptAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	p, err := OpenPins(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	var prov, key [32]byte
	prov[0], key[0] = 1, 2
	if err := p.Pin(1, prov, key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, pinsFile)); err != nil {
		t.Fatalf("the pin file must be on disk once a key is pinned: %v", err)
	}
	reopened, err := OpenPins(dir, true)
	if err != nil {
		t.Fatalf("a restart with the file present must open: %v", err)
	}
	if got, ok := reopened.Lookup(1, prov); !ok || got != key {
		t.Fatal("the pinned key must survive a restart")
	}
}

func TestPinsRefuseADifferentKeyForAPinnedProvider(t *testing.T) {
	p, _ := OpenPins(t.TempDir(), false)
	var prov, a, b [32]byte
	prov[0], a[0], b[0] = 1, 2, 3
	if err := p.Pin(1, prov, a); err != nil {
		t.Fatal(err)
	}
	if err := p.Pin(1, prov, b); err == nil {
		t.Fatal("a second key for a pinned provider must be refused, not replaced (QG37)")
	}
}

func TestMissingPinFileForAQueueWithEntriesRefusesToStart(t *testing.T) {
	if _, err := OpenPins(t.TempDir(), true); err == nil {
		t.Fatal("a queue with entries and no pin file must refuse to start, not treat every key as new (QG37)")
	}
}

func TestAKeyThatIsNotThePinnedOneDoesNotVote(t *testing.T) {
	f := newSignedFixture(t)
	var other [32]byte
	other[0] = 99
	if err := f.pins.Pin(1, f.replicas[0].Provider, other); err != nil {
		t.Fatal(err)
	}
	p, _ := f.producer(t, true)
	res, err := p.Append(context.Background(), f.entry, f.sig, f.ct)
	if _, failed := res.Failed["a"]; !failed {
		t.Fatalf("the replica with another key must not vote: %+v (err %v)", res, err)
	}
}
