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
	// Refusals are wire forms that the reader must refuse with the vector's context
	// (LR4). Rust checks the same list.
	Refusals []struct {
		Name    string `json:"name"`
		WireHex string `json:"wire_hex"`
	} `json:"refusals"`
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
	got, err := VerifyLeaseRecord(wire, genesis, provider, v.LeaseID, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0))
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
		if _, err := VerifyLeaseRecord(c.wire, c.genesis, c.prov, v.LeaseID, c.key, c.at); err == nil {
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

// LR1: a record for another lease of the same provider is refused.
func TestAnotherLeasesRecordIsRefused(t *testing.T) {
	v, priv, genesis, provider := loadVector(t)
	wire, _ := SignLeaseRecord(priv, recordFrom(v, genesis, provider))
	if _, err := VerifyLeaseRecord(wire, genesis, provider, v.LeaseID+1, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0)); err == nil {
		t.Fatal("a record for lease 7 verified as lease 8")
	}
}

// LR2: one spelling of an address. Zones, IPv4-mapped IPv6, capitals and long zeros
// are refused; the canonical text is accepted.
func TestOnlyOneSpellingOfAnAddressIsAccepted(t *testing.T) {
	v, priv, genesis, provider := loadVector(t)
	for _, hp := range []string{
		"[fe80::1%eth0]:8443",
		"[::ffff:203.0.113.7]:8443",
		"[2001:DB8::7]:8443",
		"[2001:0db8:0000::7]:8443",
		"203.0.113.07:8443",
	} {
		r := recordFrom(v, genesis, provider)
		r.HostPort = hp
		r.Port = 8443
		wire, err := SignLeaseRecord(priv, r)
		if err == nil {
			_, err = VerifyLeaseRecord(wire, genesis, provider, v.LeaseID, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0))
		}
		if err == nil {
			t.Fatalf("%s: accepted", hp)
		}
	}
	canonical := recordFrom(v, genesis, provider)
	canonical.HostPort = "[2001:db8::7]:8443"
	wire, err := SignLeaseRecord(priv, canonical)
	if err != nil {
		t.Fatalf("the canonical IPv6 spelling was refused: %v", err)
	}
	if _, err := VerifyLeaseRecord(wire, genesis, provider, v.LeaseID, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0)); err != nil {
		t.Fatalf("the canonical IPv6 spelling did not verify: %v", err)
	}
}

// LR3: the address rule is a separate check, applied when a record is taken.
func TestTheAddressRuleRefusesLoopbackAndMetadataAndUnspecified(t *testing.T) {
	v, _, genesis, provider := loadVector(t)
	for _, hp := range []string{"127.0.0.1:8443", "0.0.0.0:8443", "169.254.169.254:8443", "10.0.0.5:8443", "100.64.0.9:8443", "224.0.0.1:8443"} {
		r := recordFrom(v, genesis, provider)
		r.HostPort = hp
		if err := CheckLeaseAddress(r, false); err == nil {
			t.Fatalf("%s: passed the address rule", hp)
		}
	}
	// The vector's address is in a documentation range, which the address rule refuses
	// in production. The byte reader accepts it (the vector verifies), because the
	// address rule is not part of the bytes.
	if err := CheckLeaseAddress(recordFrom(v, genesis, provider), false); err == nil {
		t.Fatal("a documentation address passed the address rule")
	}
}

// LR4: every refusal in the vector is refused, with the vector's own context.
func TestEveryVectorRefusalIsRefused(t *testing.T) {
	v, priv, _, _ := loadVector(t)
	if len(v.Refusals) == 0 {
		t.Fatal("the vector has no refusals")
	}
	genesis, provider := [32]byte{}, [32]byte{}
	g, _ := hex.DecodeString(v.GenesisHex)
	p, _ := hex.DecodeString(v.ProviderHex)
	copy(genesis[:], g)
	copy(provider[:], p)
	for _, r := range v.Refusals {
		wire, err := hex.DecodeString(r.WireHex)
		if err != nil {
			t.Fatalf("%s: bad hex", r.Name)
		}
		if _, err := VerifyLeaseRecord(wire, genesis, provider, v.LeaseID, priv.Public().(ed25519.PublicKey), time.Unix(v.ReadAt, 0)); err == nil {
			t.Fatalf("%s: accepted", r.Name)
		}
	}
}
