package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
)

type fakeQueueFunds struct {
	deposit, free uint64
	err           error
}

func (f fakeQueueFunds) QueueDeposit(context.Context) (uint64, error) { return f.deposit, f.err }
func (f fakeQueueFunds) FreeBalance(context.Context) (uint64, error)  { return f.free, nil }

func TestQueueCreateSaysWhatIsHeldBeforeItSigns(t *testing.T) {
	var out bytes.Buffer
	if err := showQueueDeposit(context.Background(), fakeQueueFunds{deposit: 10, free: 11}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10 units are held", "queue retire", "queue remove"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("%q is not said: %s", want, out.String())
		}
	}
	for name, funds := range map[string]fakeQueueFunds{
		"an account that would keep nothing": {deposit: 10, free: 10},
		"a deposit that can't be read":       {deposit: 10, free: 100, err: errors.New("no such constant")},
	} {
		out.Reset()
		if err := showQueueDeposit(context.Background(), funds, &out); err == nil || out.Len() != 0 {
			t.Fatalf("%s: err %v, said %q", name, err, out.String())
		}
	}
}

func TestAQueueIsRetiredThenRemoved(t *testing.T) {
	active := queueregistry.Record{Found: true, Version: 1}
	retired := queueregistry.Record{Found: true, Version: 1, Retired: true}
	for _, c := range []struct {
		command string
		record  queueregistry.Record
		ok      bool
	}{
		{"retire", active, true}, {"retire", retired, false}, {"retire", queueregistry.Record{}, false},
		{"remove", active, false}, {"remove", retired, true}, {"remove", queueregistry.Record{}, false},
	} {
		if err := queueCanEnd(c.command, c.record); (err == nil) != c.ok {
			t.Fatalf("%s %+v: %v", c.command, c.record, err)
		}
	}
}
