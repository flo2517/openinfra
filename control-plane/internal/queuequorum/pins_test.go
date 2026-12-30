package queuequorum

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testGenesis = [32]byte{1}

func TestPinsCreatedOnFirstUseAndKeptAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	p, err := OpenPins(dir, testGenesis, []byte("q"), 1, false)
	if err != nil {
		t.Fatal(err)
	}
	var prov, key [32]byte
	prov[0], key[0] = 1, 2
	if err := p.Pin(1, prov, key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, PinFileName(testGenesis, []byte("q")))); err != nil {
		t.Fatalf("the pin file must be on disk once a key is pinned: %v", err)
	}
	reopened, err := OpenPins(dir, testGenesis, []byte("q"), 1, true)
	if err != nil {
		t.Fatalf("a restart with the file present must open: %v", err)
	}
	if got, ok := reopened.Lookup(1, prov); !ok || got != key {
		t.Fatal("the pinned key must survive a restart")
	}
}

func TestPinsRefuseADifferentKeyForAPinnedProvider(t *testing.T) {
	p, _ := OpenPins(t.TempDir(), testGenesis, []byte("q"), 1, false)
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
	if _, err := OpenPins(t.TempDir(), testGenesis, []byte("q"), 1, true); err == nil {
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
	res, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
	if _, failed := res.Failed["a"]; !failed {
		t.Fatalf("the replica with another key must not vote: %+v (err %v)", res, err)
	}
}

func TestAFailedPinWriteLeavesNoVote(t *testing.T) {
	p := &Pins{path: filepath.Join(t.TempDir(), "missing", "pins.json"), m: map[string]string{}}
	var prov, key [32]byte
	prov[0], key[0] = 1, 2
	if err := p.Pin(1, prov, key); err == nil {
		t.Fatal("a pin that cannot be written must fail")
	}
	if _, ok := p.Lookup(1, prov); ok {
		t.Fatal("a pin not on disk must not be in memory, or the next append votes on it (QG55a)")
	}
}

func TestMalformedPinFilesRefuseToOpen(t *testing.T) {
	name := PinFileName(testGenesis, []byte("q"))
	cases := map[string]string{
		"null":      "null",
		"empty map": "{}",
		"bad key":   `{"x/yz": "00"}`,
		"bad value": `{"1/` + strings.Repeat("00", 32) + `": "zz"}`,
	}
	for label, body := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenPins(dir, testGenesis, []byte("q"), 1, true); err == nil {
			t.Fatalf("%s must refuse to open (QG55b)", label)
		}
	}
}

func TestEntriesWithoutAPinForTheVersionRefuse(t *testing.T) {
	dir := t.TempDir()
	var prov, key [32]byte
	prov[0], key[0] = 1, 2
	p, _ := OpenPins(dir, testGenesis, []byte("q"), 2, false)
	if err := p.Pin(2, prov, key); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPins(dir, testGenesis, []byte("q"), 3, true); err == nil {
		t.Fatal("entries at version 3 with only a version 2 pin must refuse (QG55c)")
	}
}

func TestTwoQueuesDoNotShareAPinFile(t *testing.T) {
	if PinFileName(testGenesis, []byte("q1")) == PinFileName(testGenesis, []byte("q2")) {
		t.Fatal("two queues must have two pin files (QG55c)")
	}
	if PinFileName([32]byte{1}, []byte("q")) == PinFileName([32]byte{2}, []byte("q")) {
		t.Fatal("the same queue on two chains must have two pin files (QG55c)")
	}
}
