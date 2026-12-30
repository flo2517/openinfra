package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The version 2 vector (ADR-069 Amendment 5 §4): the same fields as the version 1 vector,
// plus container_port. The Rust reader checks the same wire bytes and refusals.
const leaseV2VectorPath = "testdata/lease-endpoint-record-v2.json"

type leaseV2Vector struct {
	leaseVector
	ContainerPort uint16 `json:"container_port"`
}

func recordV2From(v leaseV2Vector, genesis, provider [32]byte) LeaseRecord {
	r := recordFrom(v.leaseVector, genesis, provider)
	r.ContainerPort = v.ContainerPort
	return r
}

// TestWriteLeaseV2Vector regenerates the committed vector. It runs only with
// OPENINFRA_WRITE_LEASE_V2=1, and the committed file is checked against it below.
func TestWriteLeaseV2Vector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_LEASE_V2") != "1" {
		t.Skip("set OPENINFRA_WRITE_LEASE_V2=1 to regenerate the vector")
	}
	base, priv, genesis, provider := loadVector(t)
	v := leaseV2Vector{leaseVector: base, ContainerPort: 8080}
	v.Port = 20443
	v.HostPort = "203.0.113.7:20443"
	wire, err := SignLeaseRecord(priv, recordV2From(v, genesis, provider))
	if err != nil {
		t.Fatal(err)
	}
	v.WireHex = hex.EncodeToString(wire)
	v.Refusals = nil
	for _, c := range v2Refusals(t, priv, recordV2From(v, genesis, provider), v.LeaseID) {
		v.Refusals = append(v.Refusals, struct {
			Name    string `json:"name"`
			WireHex string `json:"wire_hex"`
		}{c.name, hex.EncodeToString(c.wire)})
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leaseV2VectorPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

type namedWire struct {
	name string
	wire []byte
}

// v2Refusals builds the wire forms the reader must refuse for a version 2 record.
func v2Refusals(t *testing.T, priv ed25519.PrivateKey, r LeaseRecord, lease uint64) []namedWire {
	t.Helper()
	// container_port zero, signed: a version 2 record names no container, so it is refused.
	zero := r.SignedBytes()
	portAt := len(leaseRecordDomain) + 1 + 32 + 8 + 32 + 2 // after the port field
	zero[portAt], zero[portAt+1] = 0, 0
	zeroWire := append(append([]byte{}, zero...), ed25519.Sign(priv, zero)...)
	// version 2 bytes with the version byte set to 1: the container field would read as the
	// fingerprint, and the signature no longer matches.
	asV1 := r.SignedBytes()
	asV1[len(leaseRecordDomain)] = leaseRecordVersion
	asV1Wire := append(append([]byte{}, asV1...), ed25519.Sign(priv, asV1)...)
	return []namedWire{
		{"container port zero", zeroWire},
		{"version 2 bytes under version 1", asV1Wire},
	}
}

// The committed version 2 vector signs to the same bytes and verifies at its read time.
func TestTheCommittedVersion2VectorSignsAndVerifies(t *testing.T) {
	raw, err := os.ReadFile(leaseV2VectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v leaseV2Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(v.SeedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	var genesis, provider [32]byte
	g, _ := hex.DecodeString(v.GenesisHex)
	p, _ := hex.DecodeString(v.ProviderHex)
	copy(genesis[:], g)
	copy(provider[:], p)
	r := recordV2From(v, genesis, provider)
	wire, err := SignLeaseRecord(priv, r)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(wire); got != v.WireHex {
		t.Fatalf("wire bytes differ from the vector:\n got %s\nwant %s", got, v.WireHex)
	}
	got, err := VerifyLeaseRecord(wire, genesis, provider, v.LeaseID, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0))
	if err != nil {
		t.Fatalf("vector refused: %v", err)
	}
	if got.Port != v.Port || got.ContainerPort != v.ContainerPort || got.HostPort != v.HostPort {
		t.Fatalf("decoded %+v", got)
	}
	for _, c := range v.Refusals {
		b, _ := hex.DecodeString(c.WireHex)
		if _, err := VerifyLeaseRecord(b, genesis, provider, v.LeaseID, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0)); err == nil {
			t.Fatalf("%s: accepted", c.Name)
		}
	}
}

// A version 1 record still reads, and it carries no container port, so it routes to nothing.
func TestAVersion1RecordReadsWithNoContainerPort(t *testing.T) {
	v, priv, genesis, provider := loadVector(t)
	wire, err := SignLeaseRecord(priv, recordFrom(v, genesis, provider))
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyLeaseRecord(wire, genesis, provider, v.LeaseID, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0))
	if err != nil {
		t.Fatalf("version 1 refused: %v", err)
	}
	if got.ContainerPort != 0 {
		t.Fatalf("version 1 carries a container port %d", got.ContainerPort)
	}
	if tg := TargetOf(got); tg.ContainerPort != 0 || tg.Endpoint != v.HostPort || tg.Port != v.Port {
		t.Fatalf("target %+v", tg)
	}
}

// A version 1 record (no container port) opens nothing, even on the declared port: the
// gateway routes only to a container, and a version 1 record names none (Amendment 5 §4).
func TestAVersion1RecordOpensNoRoute(t *testing.T) {
	joined := NewDeclared()
	openDeclared(t, joined)
	v1 := Target{Endpoint: "127.0.0.1:443", Port: 443, Account: [32]byte{1}, Genesis: [32]byte{1}, Key: []byte("key")}
	if got := refreshedRoutes(t, joined, map[uint64]Target{7: v1}); len(got) != 0 {
		t.Fatalf("a version 1 record routed: %v", got)
	}
}

// The container port must be the declared port; the published port may differ from it.
func TestTheContainerPortIsTheDeclaredPort(t *testing.T) {
	joined := NewDeclared()
	openDeclared(t, joined)
	ok := Target{Endpoint: "127.0.0.1:20443", Port: 20443, ContainerPort: 443, Account: [32]byte{1}, Genesis: [32]byte{1}, Key: []byte("key")}
	if got := refreshedRoutes(t, joined, map[uint64]Target{7: ok}); len(got) != 1 {
		t.Fatalf("routed %v, want [7]: the declared 443 is the container port", got)
	}
	other := ok
	other.ContainerPort = 8080
	if got := refreshedRoutes(t, joined, map[uint64]Target{7: other}); len(got) != 0 {
		t.Fatalf("a container port other than the declared one routed: %v", got)
	}
}
