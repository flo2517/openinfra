package portalindex

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestLogFileRoundTripsAndStillVerifies(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, lifecycle()...)

	encoded, err := EncodeLog(entries)
	if err != nil {
		t.Fatalf("EncodeLog: %v", err)
	}
	decoded, err := DecodeLog(encoded)
	if err != nil {
		t.Fatalf("DecodeLog: %v", err)
	}
	if len(decoded) != len(entries) {
		t.Fatalf("decoded %d entries, want %d", len(decoded), len(entries))
	}
	for i := range entries {
		if decoded[i].EventID != entries[i].EventID || !bytes.Equal(decoded[i].Payload, entries[i].Payload) {
			t.Fatalf("entry %d changed in round trip", i)
		}
	}

	before, err := Project(entries, trusted(signer))
	if err != nil {
		t.Fatal(err)
	}
	after, err := Project(decoded, trusted(signer))
	if err != nil {
		t.Fatalf("Project over decoded file: %v", err)
	}
	if before.Fingerprint() != after.Fingerprint() {
		t.Fatal("projection changed after a file round trip")
	}
}

func TestDecodeLogRejectsMalformedFields(t *testing.T) {
	cases := map[string]string{
		"not json":      `{`,
		"unknown field": `{"entries":[],"extra":1}`,
		"short hash":    `{"entries":[{"event_id":"00","subject_type":"WORKLOAD_LIFECYCLE","subject_id":"","sequence":1,"prev_event_hash":"00","event_type":"SCHEDULING","payload":"","payload_hash":"00","signer_public_key":"00","signature":"00"}]}`,
		"bad signature": `{"entries":[{"event_id":"` + strings.Repeat("00", 32) + `","subject_type":"WORKLOAD_LIFECYCLE","subject_id":"","sequence":1,"prev_event_hash":"` + strings.Repeat("00", 32) + `","event_type":"SCHEDULING","payload":"","payload_hash":"` + strings.Repeat("00", 32) + `","signer_public_key":"` + strings.Repeat("00", 32) + `","signature":"zz"}]}`,
	}
	for name, input := range cases {
		if _, err := DecodeLog([]byte(input)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseTrustedKeys(t *testing.T) {
	signer := newTestSigner(t)
	key := signer.PublicKey()
	csv := hex.EncodeToString(key[:])
	keys, err := ParseTrustedKeys(csv + ", " + csv)
	if err != nil {
		t.Fatalf("ParseTrustedKeys: %v", err)
	}
	if len(keys) != 2 || keys[0] != key {
		t.Fatalf("keys = %v", keys)
	}
	if keys, err := ParseTrustedKeys("  "); err != nil || len(keys) != 0 {
		t.Fatalf("empty input: keys=%v err=%v", keys, err)
	}
	if _, err := ParseTrustedKeys("abcd"); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestDecodeLogOfNothingIsEmptyNotTrusted(t *testing.T) {
	entries, err := DecodeLog([]byte(`{"entries":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Project(entries, [][32]byte{{1}}); !errors.Is(err, ErrEmptyLog) {
		t.Fatalf("err = %v, want ErrEmptyLog", err)
	}
}
