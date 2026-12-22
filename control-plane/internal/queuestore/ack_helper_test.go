package queuestore

import (
	"testing"

	"github.com/openinfra/network/internal/queueentry"
)

// ackAt acknowledges sequence seq for consumer with the hash the store holds at
// that sequence, as the node does for every ack (QA3b). It returns the error from
// AckVerified, so a test can check a refusal.
func ackAt(t *testing.T, s *Store, queueID []byte, producer, consumer [32]byte, seq uint64) error {
	t.Helper()
	st, err := s.Get(queueID, producer, seq)
	if err != nil {
		t.Fatalf("get %d: %v", seq, err)
	}
	h, err := queueentry.EntryHash(st.Entry)
	if err != nil {
		t.Fatal(err)
	}
	return s.AckVerified(queueID, producer, consumer, seq, h)
}
