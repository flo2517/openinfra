package main

import (
	"reflect"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
)

// A queue that holds entries is reserved before an empty one, whatever its hex id, and the order does not
// depend on the map's iteration: the result is the same every time.
func TestStartOrderPutsQueuesWithEntriesFirst(t *testing.T) {
	ids := map[string][]byte{"aa": {0xaa}, "bb": {0xbb}, "cc": {0xcc}, "dd": {0xdd}}
	bundles := map[string]*queueregistry.Bundle{}
	for k, id := range ids {
		bundles[k] = &queueregistry.Bundle{QueueID: id}
	}
	held := func(id []byte) int64 {
		if id[0] == 0xdd || id[0] == 0xbb {
			return 4096
		}
		return 0
	}
	want := []string{"bb", "dd", "aa", "cc"}
	for i := 0; i < 50; i++ {
		if got := startOrder(bundles, held); !reflect.DeepEqual(got, want) {
			t.Fatalf("start order %v, want %v", got, want)
		}
	}
}
