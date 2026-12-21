package queueentry

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// vectorFile is the cross-language fixture. It lives with the Rust mirror
// (agent-core::queue_entry) so both suites read one committed file.
func vectorFile(t *testing.T) string {
	t.Helper()
	_, src, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(src), "..", "..", "..", "provider-agent", "crates", "agent-core", "testdata", "queue-entry-vectors.json")
}

type vector struct {
	Name              string `json:"name"`
	QueueIDHex        string `json:"queue_id_hex"`
	ProducerKeyHex    string `json:"producer_key_hex"`
	Sequence          uint64 `json:"sequence"`
	PrevEntryHashHex  string `json:"prev_entry_hash_hex"`
	GroupHex          string `json:"group_hex"`
	PayloadHashHex    string `json:"payload_hash_hex"`
	CiphertextHashHex string `json:"ciphertext_hash_hex"`
	Deadline          uint64 `json:"deadline"`
	CoreBytesHex      string `json:"core_bytes_hex"`
	EntryHashHex      string `json:"entry_hash_hex"`
	MessageIDHex      string `json:"message_id_hex"`
}

func mustHex(t *testing.T, s string, n int) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	if n >= 0 && len(b) != n {
		t.Fatalf("hex %q has %d bytes, want %d", s, len(b), n)
	}
	return b
}

func to32(t *testing.T, s string) [32]byte {
	var out [32]byte
	copy(out[:], mustHex(t, s, 32))
	return out
}

func loadVectors(t *testing.T) ([]vector, []Entry) {
	t.Helper()
	raw, err := os.ReadFile(vectorFile(t))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct {
		Schema  string   `json:"schema"`
		Vectors []vector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if file.Schema != "openinfra-queue-entry-vectors-v1" {
		t.Fatalf("unexpected schema %q", file.Schema)
	}
	var entries []Entry
	for _, v := range file.Vectors {
		entries = append(entries, Entry{
			QueueID:        mustHex(t, v.QueueIDHex, -1),
			ProducerKey:    to32(t, v.ProducerKeyHex),
			Sequence:       v.Sequence,
			PrevEntryHash:  to32(t, v.PrevEntryHashHex),
			Group:          mustHex(t, v.GroupHex, -1),
			PayloadHash:    to32(t, v.PayloadHashHex),
			CiphertextHash: to32(t, v.CiphertextHashHex),
			Deadline:       v.Deadline,
		})
	}
	return file.Vectors, entries
}

func TestCommittedVectors(t *testing.T) {
	vecs, entries := loadVectors(t)
	if len(vecs) < 3 {
		t.Fatalf("want at least 3 vectors, got %d", len(vecs))
	}
	for i, v := range vecs {
		e := entries[i]
		cb, err := CoreBytes(e)
		if err != nil {
			t.Fatalf("%s: CoreBytes: %v", v.Name, err)
		}
		if !bytes.Equal(cb, mustHex(t, v.CoreBytesHex, -1)) {
			t.Errorf("%s: core bytes drift", v.Name)
		}
		eh, err := EntryHash(e)
		if err != nil {
			t.Fatalf("%s: EntryHash: %v", v.Name, err)
		}
		if eh != to32(t, v.EntryHashHex) {
			t.Errorf("%s: entry hash drift", v.Name)
		}
		mid := MessageID(e.QueueID, e.ProducerKey, e.Sequence, e.PayloadHash)
		if mid != to32(t, v.MessageIDHex) {
			t.Errorf("%s: message id drift", v.Name)
		}
	}
}

func TestVectorChainVerifies(t *testing.T) {
	_, entries := loadVectors(t)
	if err := VerifyProducerChain(entries[:2]); err != nil {
		t.Fatalf("chained pair should verify: %v", err)
	}
}

func TestChainRejectsGapReorderAndBrokenLink(t *testing.T) {
	_, entries := loadVectors(t)
	v1, v2 := entries[0], entries[1]

	if err := VerifyProducerChain([]Entry{v2}); err == nil {
		t.Error("a run starting at sequence 2 must fail")
	}
	if err := VerifyProducerChain([]Entry{v2, v1}); err == nil {
		t.Error("a reordered run must fail")
	}
	broken := v2
	broken.PrevEntryHash[0] ^= 0x01
	if err := VerifyProducerChain([]Entry{v1, broken}); err == nil {
		t.Error("a wrong prev_entry_hash must fail")
	}
	gap := v2
	gap.Sequence = 3
	if err := VerifyProducerChain([]Entry{v1, gap}); err == nil {
		t.Error("a sequence gap must fail")
	}
	if err := VerifyProducerChain([]Entry{v1, entries[2]}); err == nil {
		t.Error("a different queue or producer must fail")
	}
}

func TestValidateRules(t *testing.T) {
	_, entries := loadVectors(t)
	base := entries[0]

	cases := map[string]func(e *Entry){
		"empty queue id":      func(e *Entry) { e.QueueID = nil },
		"long queue id":       func(e *Entry) { e.QueueID = bytes.Repeat([]byte{'q'}, MaxQueueIDBytes+1) },
		"long group":          func(e *Entry) { e.Group = bytes.Repeat([]byte{'g'}, MaxGroupBytes+1) },
		"sequence zero":       func(e *Entry) { e.Sequence = 0 },
		"seq1 with prev hash": func(e *Entry) { e.PrevEntryHash[5] = 1 },
	}
	for name, mutate := range cases {
		e := base
		e.QueueID = append([]byte(nil), base.QueueID...)
		mutate(&e)
		if _, err := CoreBytes(e); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := CoreBytes(Entry{}); err == nil || !strings.Contains(err.Error(), "queue_id") {
		t.Errorf("empty entry error should name queue_id, got %v", err)
	}
}

func TestMessageIDIgnoresCiphertextAndDeadline(t *testing.T) {
	_, entries := loadVectors(t)
	a := entries[0]
	b := a
	b.CiphertextHash[0] ^= 0xff
	b.Deadline++
	if MessageID(a.QueueID, a.ProducerKey, a.Sequence, a.PayloadHash) != MessageID(b.QueueID, b.ProducerKey, b.Sequence, b.PayloadHash) {
		t.Error("message id must depend only on queue, producer, sequence and payload hash")
	}
	ha, _ := EntryHash(a)
	hb, _ := EntryHash(b)
	if ha == hb {
		t.Error("entry hash must change when the ciphertext hash or deadline changes")
	}
}
