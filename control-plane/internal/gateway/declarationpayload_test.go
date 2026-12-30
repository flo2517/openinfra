package gateway

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// payloadVector is the committed cross-language vector for the sealed declaration payload.
type payloadVector struct {
	Payload        string `json:"payload"`
	Message        string `json:"message"`
	LargestPayload string `json:"largest_payload"`
	LargestMessage string `json:"largest_message"`
	LargestLabel   string `json:"largest_label"`
}

func signedLargest(t *testing.T) IngressDeclaration {
	t.Helper()
	d := ingressDraft()
	d.Label = strings.Repeat("a", 63)
	signed, err := Sign(ingressKey(t), d)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestPayloadRoundTripsAndHasOneEncoding(t *testing.T) {
	d, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	p, err := EncodeDeclarationPayload(d)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeDeclarationPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := EncodeDeclarationPayload(back)
	if !bytes.Equal(p, again) {
		t.Fatal("a decoded payload does not re-encode to the same bytes")
	}
	if err := VerifyDeclaration(back); err != nil {
		t.Fatalf("the decoded declaration does not verify: %v", err)
	}
	if _, err := DecodeDeclarationPayload(append(append([]byte(nil), p...), 0)); err == nil {
		t.Fatal("a trailing byte was accepted")
	}
	if _, err := DecodeDeclarationPayload(p[:len(p)-1]); err == nil {
		t.Fatal("a truncated payload was accepted")
	}
	wrongVersion := append([]byte(nil), p...)
	wrongVersion[0] = 2
	if _, err := DecodeDeclarationPayload(wrongVersion); err == nil {
		t.Fatal("version 2 was accepted")
	}
}

func TestOnlyComposite65IsAcceptedForADeclaration(t *testing.T) {
	d, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	d.CompositeKey = append(append([]byte(nil), d.CompositeKey...), make([]byte, 640)...)
	if _, err := EncodeDeclarationPayload(d); err == nil {
		t.Fatal("a non-Composite65 key was encoded")
	}
}

func TestTheLargestDeclarationFitsTheFrameLimit(t *testing.T) {
	d := signedLargest(t)
	p, err := EncodeDeclarationPayload(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(p) > MaxDeclarationPayloadBytes || MaxDeclarationPayloadBytes > 8<<10-82-1200 {
		t.Fatalf("the largest payload is %d bytes, bound %d", len(p), MaxDeclarationPayloadBytes)
	}
}

// TestWriteDeclarationPayloadVector regenerates testdata/ingress-payload-go.json when
// OPENINFRA_WRITE_PAYLOAD_VECTOR=1 is set. The Rust side (agent-chain, ingress_slots) reads it.
func TestWriteDeclarationPayloadVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_PAYLOAD_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_PAYLOAD_VECTOR=1 to regenerate")
	}
	d, err := Sign(ingressKey(t), ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	p, err := EncodeDeclarationPayload(d)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := d.Message()
	large := signedLargest(t)
	lp, err := EncodeDeclarationPayload(large)
	if err != nil {
		t.Fatal(err)
	}
	lmsg, _ := large.Message()
	v := payloadVector{
		Payload: hex.EncodeToString(p), Message: hex.EncodeToString(msg),
		LargestPayload: hex.EncodeToString(lp), LargestMessage: hex.EncodeToString(lmsg),
		LargestLabel: large.Label,
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(filepath.Join("testdata", "ingress-payload-go.json"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestPayloadVectorIsCommitted checks the committed bytes: they decode, re-encode to the same
// bytes, carry the signed message, and verify. The signature is randomized, so the bytes are
// not regenerated here.
func TestPayloadVectorIsCommitted(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ingress-payload-go.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v payloadVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ payload, message string }{{v.Payload, v.Message}, {v.LargestPayload, v.LargestMessage}} {
		p, err := hex.DecodeString(c.payload)
		if err != nil {
			t.Fatal(err)
		}
		d, err := DecodeDeclarationPayload(p)
		if err != nil {
			t.Fatalf("the committed payload does not decode: %v", err)
		}
		again, _ := EncodeDeclarationPayload(d)
		if !bytes.Equal(again, p) {
			t.Fatal("the committed payload does not re-encode to its own bytes")
		}
		msg, _ := d.Message()
		if hex.EncodeToString(msg) != c.message {
			t.Fatal("the committed message does not match the declaration")
		}
		if err := VerifyDeclaration(d); err != nil {
			t.Fatalf("the committed declaration does not verify: %v", err)
		}
	}
}
