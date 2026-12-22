// Package queuequery holds the signed preimage of a held-entry query
// (ADR-060 Amendment 4), shared by the queue node and the tenant client.
package queuequery

import (
	"encoding/binary"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// Context is the composite signature context of a held-entry query.
const Context = "openinfra-queue-query-v1"

// MaxLifetimeSeconds bounds how far ahead a query's valid_until may be.
const MaxLifetimeSeconds = 300

// Core is the signed preimage: u32le-prefixed queue id, producer key, u64le
// sequence, genesis, provider, u64le valid_until.
func Core(q *queuev1.HeldEntryRequest) []byte {
	var out []byte
	out = binary.LittleEndian.AppendUint32(out, uint32(len(q.QueueId)))
	out = append(out, q.QueueId...)
	out = append(out, q.ProducerKey...)
	out = binary.LittleEndian.AppendUint64(out, q.Sequence)
	out = append(out, q.Genesis...)
	out = append(out, q.Provider...)
	return binary.LittleEndian.AppendUint64(out, q.ValidUntil)
}
