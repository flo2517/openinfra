package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// The opening vector (Amendment 5, section 3): one declaration payload, its digest, the 73-byte
// opening, the nonce, the signed message and the signature. The Rust reader reads the same file.
const openingVectorPath = "testdata/ingress-opening-v1.json"

type openingVector struct {
	PayloadHex         string `json:"payload_hex"`
	DigestHex          string `json:"digest_hex"`
	GenesisHex         string `json:"genesis_hex"`
	GatewayHex         string `json:"gateway_account_hex"`
	ProviderHex        string `json:"provider_hex"`
	Lease              uint64 `json:"lease"`
	HostPort           string `json:"host_port"`
	ContainerPort      uint16 `json:"container_port"`
	TransportSeedHex   string `json:"transport_seed_hex"`
	TransportPublicHex string `json:"transport_public_hex"`
	NonceHex           string `json:"nonce_hex"`
	OpeningHex         string `json:"opening_hex"`
	MessageHex         string `json:"message_hex"`
	SignatureHex       string `json:"signature_hex"`
}

func seqBytes(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// buildOpeningVector computes every field from the inputs. Ed25519 is deterministic, so the same
// inputs always give the same bytes.
func buildOpeningVector(t *testing.T) openingVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/ingress-payload-go.json")
	if err != nil {
		t.Fatal(err)
	}
	var pv payloadVector
	if err := json.Unmarshal(raw, &pv); err != nil {
		t.Fatal(err)
	}
	payload, _ := hex.DecodeString(pv.Payload)
	d, err := DecodeDeclarationPayload(payload)
	if err != nil {
		t.Fatalf("payload vector does not decode: %v", err)
	}
	digest, err := DeclarationDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(payload); sum != digest {
		t.Fatal("digest is not SHA-256 of the payload bytes")
	}
	genesis := [32]byte{0x6e, 0x65, 0x73, 0x69, 0x73}
	gateway := [32]byte{}
	copy(gateway[:], seqBytes(0x50))
	provider := [32]byte{}
	copy(provider[:], seqBytes(0x40))
	var nonce [32]byte
	copy(nonce[:], seqBytes(0x91))
	seed := seqBytes(0x31)
	priv := ed25519.NewKeyFromSeed(seed)
	const hostPort = "203.0.113.7:20443"
	const lease = 7
	msg, err := OpeningMessage(genesis, gateway, provider, lease, hostPort, d.Port, digest, nonce)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, msg)
	return openingVector{
		PayloadHex: pv.Payload, DigestHex: hex.EncodeToString(digest[:]),
		GenesisHex: hex.EncodeToString(genesis[:]), GatewayHex: hex.EncodeToString(gateway[:]),
		ProviderHex: hex.EncodeToString(provider[:]), Lease: lease, HostPort: hostPort, ContainerPort: d.Port,
		TransportSeedHex: hex.EncodeToString(seed), TransportPublicHex: hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		NonceHex: hex.EncodeToString(nonce[:]), OpeningHex: hex.EncodeToString(OpeningHead(lease, gateway, digest)),
		MessageHex: hex.EncodeToString(msg), SignatureHex: hex.EncodeToString(sig),
	}
}

// TestWriteOpeningVector regenerates the committed vector when OPENINFRA_WRITE_OPENING_VECTOR=1.
func TestWriteOpeningVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_OPENING_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_OPENING_VECTOR=1 to regenerate")
	}
	out, _ := json.MarshalIndent(buildOpeningVector(t), "", "  ")
	if err := os.WriteFile(openingVectorPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The committed vector is reproduced exactly, and every field checks against the encoding.
func TestTheCommittedOpeningVectorIsReproduced(t *testing.T) {
	raw, err := os.ReadFile(openingVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v openingVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	want := buildOpeningVector(t)
	if v != want {
		t.Fatalf("committed opening vector differs from its encoding:\n got %+v\nwant %+v", v, want)
	}
	pub, _ := hex.DecodeString(v.TransportPublicHex)
	nonce, _ := hex.DecodeString(v.NonceHex)
	sig, _ := hex.DecodeString(v.SignatureHex)
	var genesis, gw, provider, digest, n [32]byte
	b, _ := hex.DecodeString(v.GenesisHex)
	copy(genesis[:], b)
	b, _ = hex.DecodeString(v.GatewayHex)
	copy(gw[:], b)
	b, _ = hex.DecodeString(v.ProviderHex)
	copy(provider[:], b)
	b, _ = hex.DecodeString(v.DigestHex)
	copy(digest[:], b)
	copy(n[:], nonce)
	if err := VerifyOpeningSignature(pub, genesis, gw, provider, v.Lease, v.HostPort, v.ContainerPort, digest, n, sig); err != nil {
		t.Fatalf("vector signature does not verify: %v", err)
	}
	if len(v.OpeningHex) != 2*OpeningHeadSize {
		t.Fatalf("opening is %d bytes, want %d", len(v.OpeningHex)/2, OpeningHeadSize)
	}
}

// The gateway's side against a fake Agent: the head goes first, the nonce is answered with a
// signature that verifies, and only then does the visitor's first byte reach the Agent.
func TestTheGatewayOpensBeforeAnyByteIsForwarded(t *testing.T) {
	v := buildOpeningVector(t)
	seed, _ := hex.DecodeString(v.TransportSeedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	genesis, gw, provider, digest := decodeArr(v.GenesisHex), decodeArr(v.GatewayHex), decodeArr(v.ProviderHex), decodeArr(v.DigestHex)
	target := Target{Endpoint: v.HostPort, Port: 20443, ContainerPort: v.ContainerPort, Account: provider, Genesis: genesis, Digest: digest}

	gwSide, agentSide := net.Pipe()
	defer gwSide.Close()
	defer agentSide.Close()
	nonce := decodeArr(v.NonceHex)
	errc := make(chan error, 1)
	go func() {
		head := make([]byte, OpeningHeadSize)
		if _, err := io.ReadFull(agentSide, head); err != nil {
			errc <- err
			return
		}
		if !bytes.Equal(head, openingHex(t, v.OpeningHex)) {
			errc <- io.ErrUnexpectedEOF
			return
		}
		if _, err := agentSide.Write(nonce[:]); err != nil {
			errc <- err
			return
		}
		sig := make([]byte, ed25519.SignatureSize)
		if _, err := io.ReadFull(agentSide, sig); err != nil {
			errc <- err
			return
		}
		errc <- VerifyOpeningSignature(priv.Public().(ed25519.PublicKey), genesis, gw, provider, v.Lease, v.HostPort, v.ContainerPort, digest, nonce, sig)
	}()
	if err := performOpening(gwSide, priv, gw, genesis, v.Lease, target); err != nil {
		t.Fatalf("opening: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("agent side: %v", err)
	}
}

// A route with a container port and no transport key is refused, and so is one with no digest.
func TestARouteWithoutAKeyOrDeclarationDoesNotOpen(t *testing.T) {
	v := buildOpeningVector(t)
	genesis, provider, digest := decodeArr(v.GenesisHex), decodeArr(v.ProviderHex), decodeArr(v.DigestHex)
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	withDigest := Target{Endpoint: v.HostPort, ContainerPort: v.ContainerPort, Account: provider, Genesis: genesis, Digest: digest}
	if err := performOpening(c, nil, [32]byte{}, genesis, v.Lease, withDigest); err == nil {
		t.Fatal("opened with no transport key")
	}
	noDigest := withDigest
	noDigest.Digest = [32]byte{}
	seed, _ := hex.DecodeString(v.TransportSeedHex)
	if err := performOpening(c, ed25519.NewKeyFromSeed(seed), [32]byte{}, genesis, v.Lease, noDigest); err == nil {
		t.Fatal("opened a route with no declaration digest")
	}
}

// The opening is refused on a timeout: the Agent that never answers does not hold the connection.
func TestASilentAgentEndsTheOpening(t *testing.T) {
	v := buildOpeningVector(t)
	seed, _ := hex.DecodeString(v.TransportSeedHex)
	genesis, provider, digest := decodeArr(v.GenesisHex), decodeArr(v.ProviderHex), decodeArr(v.DigestHex)
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() { _, _ = io.Copy(io.Discard, s) }() // reads the head, never answers
	target := Target{Endpoint: v.HostPort, ContainerPort: v.ContainerPort, Account: provider, Genesis: genesis, Digest: digest}
	start := time.Now()
	if err := performOpening(c, ed25519.NewKeyFromSeed(seed), [32]byte{}, genesis, v.Lease, target); err == nil {
		t.Fatal("a silent agent opened")
	}
	if time.Since(start) > OpeningAccept+time.Second {
		t.Fatalf("the opening took %v", time.Since(start))
	}
}

func decodeArr(s string) [32]byte {
	var out [32]byte
	b, _ := hex.DecodeString(s)
	copy(out[:], b)
	return out
}

func openingHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
