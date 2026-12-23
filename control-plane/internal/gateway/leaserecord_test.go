package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The committed vector is the same bytes the Rust reader checks (testdata).
type leaseVector struct {
	SeedHex     string `json:"seed_hex"`
	GenesisHex  string `json:"genesis_hex"`
	ProviderHex string `json:"provider_hex"`
	LeaseID     uint64 `json:"lease_id"`
	Port        uint16 `json:"port"`
	Fingerprint string `json:"key_fingerprint_hex"`
	SignedAt    uint64 `json:"signed_at"`
	Lifetime    uint32 `json:"lifetime"`
	HostPort    string `json:"host_port"`
	WireHex     string `json:"wire_hex"`
	ReadAt      int64  `json:"read_at"`
}

func loadVector(t *testing.T) (leaseVector, ed25519.PrivateKey, [32]byte, [32]byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/lease-endpoint-record-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v leaseVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(v.SeedHex)
	var genesis, provider [32]byte
	g, _ := hex.DecodeString(v.GenesisHex)
	p, _ := hex.DecodeString(v.ProviderHex)
	copy(genesis[:], g)
	copy(provider[:], p)
	return v, ed25519.NewKeyFromSeed(seed), genesis, provider
}

func recordFrom(v leaseVector, genesis, provider [32]byte) LeaseRecord {
	var fp [32]byte
	f, _ := hex.DecodeString(v.Fingerprint)
	copy(fp[:], f)
	return LeaseRecord{Genesis: genesis, LeaseID: v.LeaseID, Provider: provider, Port: v.Port,
		KeyFingerprint: fp, SignedAt: v.SignedAt, Lifetime: v.Lifetime, HostPort: v.HostPort}
}

// The committed vector: the record rebuilt from its fields signs to the same bytes,
// and the reader accepts them at the vector's read time.
func TestTheCommittedVectorSignsAndVerifies(t *testing.T) {
	v, priv, genesis, provider := loadVector(t)
	wire, err := SignLeaseRecord(priv, recordFrom(v, genesis, provider))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(wire); got != v.WireHex {
		t.Fatalf("wire bytes differ from the vector:\n got %s\nwant %s", got, v.WireHex)
	}
	got, err := VerifyLeaseRecord(wire, genesis, provider, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0))
	if err != nil {
		t.Fatalf("vector refused: %v", err)
	}
	if got.HostPort != v.HostPort || got.LeaseID != v.LeaseID {
		t.Fatalf("decoded %+v", got)
	}
}

func TestEveryRefusalInTheVectorIsRefused(t *testing.T) {
	v, priv, genesis, provider := loadVector(t)
	base := recordFrom(v, genesis, provider)
	key := priv.Public().(ed25519.PublicKey)
	now := time.Unix(v.ReadAt, 0)
	wire, _ := SignLeaseRecord(priv, base)

	flip := append([]byte{}, wire...)
	flip[10] ^= 1
	trailing := append(append([]byte{}, wire...), 0)
	short := wire[:len(wire)-1]

	otherGenesis := genesis
	otherGenesis[0] ^= 1
	otherProvider := provider
	otherProvider[0] ^= 1
	otherKey := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	// A record under another domain (the K6 endpoint record's domain, for one) is
	// signed by the same key over the same fields and still refused.
	other := append([]byte("openinfra/endpoint-record/v1\x00"), base.SignedBytes()[len(leaseRecordDomain):]...)
	otherDomain := append(append([]byte{}, other...), ed25519.Sign(priv, other)...)

	cases := map[string]struct {
		wire    []byte
		genesis [32]byte
		prov    [32]byte
		key     ed25519.PublicKey
		at      time.Time
	}{
		"flipped byte":      {flip, genesis, provider, key, now},
		"another domain":    {otherDomain, genesis, provider, key, now},
		"trailing byte":     {trailing, genesis, provider, key, now},
		"truncated":         {short, genesis, provider, key, now},
		"other genesis":     {wire, otherGenesis, provider, key, now},
		"other provider":    {wire, genesis, otherProvider, key, now},
		"other present key": {wire, genesis, provider, otherKey, now},
		"expired":           {wire, genesis, provider, key, time.Unix(int64(v.SignedAt)+int64(v.Lifetime), 0)},
		"dated 61s ahead":   {signedAhead(t, priv, base, v.ReadAt, 61), genesis, provider, key, now},
	}
	for name, c := range cases {
		if _, err := VerifyLeaseRecord(c.wire, c.genesis, c.prov, c.key, c.at); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func signedAhead(t *testing.T, priv ed25519.PrivateKey, base LeaseRecord, readAt int64, ahead uint64) []byte {
	t.Helper()
	base.SignedAt = uint64(readAt) + ahead
	wire, err := SignLeaseRecord(priv, base)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestTheShapeIsChecked(t *testing.T) {
	v, priv, genesis, provider := loadVector(t)
	bad := map[string]func(*LeaseRecord){
		"a name, not an address": func(r *LeaseRecord) { r.HostPort = "example.test:" + strconv.Itoa(int(r.Port)) },
		"port differs":           func(r *LeaseRecord) { r.Port = r.Port + 1 },
		"lifetime zero":          func(r *LeaseRecord) { r.Lifetime = 0 },
		"lifetime over an hour":  func(r *LeaseRecord) { r.Lifetime = MaxLeaseRecordLifetime + 1 },
		"whitespace":             func(r *LeaseRecord) { r.HostPort = "203.0.113.7: 8443" },
		"host_port too long":     func(r *LeaseRecord) { r.HostPort = strings.Repeat("1", 60) + ":8443" },
	}
	for name, mutate := range bad {
		r := recordFrom(v, genesis, provider)
		mutate(&r)
		if _, err := SignLeaseRecord(priv, r); err == nil {
			t.Fatalf("%s: the signer accepted a bad shape", name)
		}
	}
}
