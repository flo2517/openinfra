package envelopesig

// Interop with the Python SDK (sdk/python/tenant_sdk/spec_envelope.py): the sealed specs in
// sdk/vectors/spec-envelope-python.json must open here, under the info composed from their genesis and
// lease id, to the spec Python sealed, and their consumer signatures must verify with Verify. The reverse
// direction is checked by sdk/python/tests/test_spec_envelope_interop.py on spec-envelope-go.json.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/openinfra/network/internal/hybridkem"
)

type specInteropRow struct {
	Name         string `json:"name"`
	Producer     string `json:"producer"`
	ProviderSeed string `json:"provider_seed"`
	ConsumerSeed string `json:"consumer_seed"`
	Consumer     string `json:"consumer_public"`
	Genesis      string `json:"genesis"`
	LeaseID      uint64 `json:"lease_id"`
	Spec         string `json:"spec"`
	Envelope     string `json:"envelope"`
	Signature    string `json:"signature"`
}

func decodeHex(t *testing.T, field, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("%s: %v", field, err)
	}
	return b
}

func TestOpenPythonSpecEnvelopes(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "spec-envelope-python.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows []specInteropRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(rows) == 0 {
		t.Fatal("the Python spec-envelope file has no rows")
	}
	for _, row := range rows {
		if row.Producer != "python" {
			t.Fatalf("%s: producer %q, expected python", row.Name, row.Producer)
		}
		providerSeed := decodeHex(t, "provider_seed", row.ProviderSeed)
		genesisBytes := decodeHex(t, "genesis", row.Genesis)
		consumerBytes := decodeHex(t, "consumer_public", row.Consumer)
		envelope := decodeHex(t, "envelope", row.Envelope)
		signature := decodeHex(t, "signature", row.Signature)
		wantSpec := decodeHex(t, "spec", row.Spec)

		var genesis [32]byte
		copy(genesis[:], genesisBytes)
		var consumer [32]byte
		copy(consumer[:], consumerBytes)

		sk, err := hybridkem.NewPrivateKey(providerSeed)
		if err != nil {
			t.Fatalf("%s: provider seed: %v", row.Name, err)
		}
		got, err := hybridkem.Open(sk, hybridkem.EnvelopeInfo(genesis, row.LeaseID), envelope)
		if err != nil {
			t.Fatalf("%s: Go could not open the Python spec envelope: %v", row.Name, err)
		}
		if !bytes.Equal(got, wantSpec) {
			t.Fatalf("%s: Go opened the Python spec to different bytes", row.Name)
		}
		if !Verify(genesis, row.LeaseID, envelope, consumer, signature) {
			t.Fatalf("%s: Go does not verify the Python signature", row.Name)
		}
	}
}
