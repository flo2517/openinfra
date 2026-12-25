package main

import (
	"sort"

	"github.com/openinfra/network/internal/queueregistry"
)

// startOrder lists the queues in the order the node reserves their room at start. A queue that already
// holds entries comes first, so a restart with less room than before keeps the queues in service, and a
// new empty queue cannot take the room from one that was served yesterday. Within each group the order is
// the queue's hex id, so the same files give the same result on every start.
func startOrder(bundles map[string]*queueregistry.Bundle, held func(queueID []byte) int64) []string {
	keys := make([]string, 0, len(bundles))
	holds := make(map[string]bool, len(bundles))
	for k, b := range bundles {
		keys = append(keys, k)
		holds[k] = held(b.QueueID) > 0
	}
	sort.Slice(keys, func(i, j int) bool {
		if holds[keys[i]] != holds[keys[j]] {
			return holds[keys[i]]
		}
		return keys[i] < keys[j]
	})
	return keys
}
