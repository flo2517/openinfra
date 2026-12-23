package gateway

import (
	"context"
	"errors"
	"testing"
)

type fakeSource struct {
	leases []uint64
	found  bool
	err    error
}

func (f fakeSource) ReplicaLeases(context.Context, [32]byte, [32]byte) ([]uint64, bool, error) {
	return f.leases, f.found, f.err
}

func TestLoadGroupRefusesAnUnknownGroup(t *testing.T) {
	_, err := LoadGroup(context.Background(), fakeSource{found: false}, [32]byte{}, [32]byte{})
	if !errors.Is(err, ErrUnknownGroup) {
		t.Fatalf("want ErrUnknownGroup, got %v", err)
	}
}

func TestLoadGroupReturnsTheLeases(t *testing.T) {
	got, err := LoadGroup(context.Background(), fakeSource{leases: []uint64{3, 4}, found: true}, [32]byte{}, [32]byte{})
	if err != nil || len(got) != 2 || got[0] != 3 {
		t.Fatalf("got %v %v", got, err)
	}
}
