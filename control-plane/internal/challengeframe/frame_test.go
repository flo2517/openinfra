package challengeframe

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

// vectorMessage is the fixed challenge the vectors sign: nonce 0x01.., genesis 0xcc.., provider
// account 0x99.., lease 4294967401, finalized block 100, block hash 0x07.., address "203.0.113.7:8443".
func vectorMessage() []byte {
	var b bytes.Buffer
	b.Write(bytes.Repeat([]byte{0x01}, 32))
	b.Write(bytes.Repeat([]byte{0xcc}, 32))
	b.Write(bytes.Repeat([]byte{0x99}, 32))
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], 4294967401)
	b.Write(u[:])
	binary.BigEndian.PutUint64(u[:], 100)
	b.Write(u[:])
	b.Write(bytes.Repeat([]byte{0x07}, 32))
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len("203.0.113.7:8443")))
	b.Write(l[:])
	b.WriteString("203.0.113.7:8443")
	return b.Bytes()
}

func vectorKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
}

// The vector is shared with the Agent's Rust gate, which must produce the same auth message and
// verify the same signature. Both sides read these bytes.
const (
	vectorAuthMessageHex = "6f70656e696e6672612f676174657761792d6368616c6c656e67652d617574682f76320055555555555555555555555555555555555555555555555555555555555555552152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12000000006b49d2000101010101010101010101010101010101010101010101010101010101010101cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc999999999999999999999999999999999999999999999999999999999999999900000001000000690000000000000064070707070707070707070707070707070707070707070707070707070707070700103230332e302e3131332e373a38343433"
	vectorSignatureHex   = "aa5f8e591a314f013213c7fc5c369a9e7c717a912b4f3095d719d23b9b85af2cef008fd5d8c0d5c50237f51999a22f3aeb851b2f3e56db426a223b267aef1909"
)

func TestFrameRoundTrip(t *testing.T) {
	var acc [32]byte
	acc[0] = 9
	f := Frame{GatewayAccount: acc, Expires: 1_800_000_000, Message: vectorMessage(), Signature: make([]byte, SignatureSize)}
	raw, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	if raw[0] != Kind {
		t.Fatalf("the frame must start with the challenge kind, got %#x", raw[0])
	}
	got, err := ReadAfterKind(bytes.NewReader(raw[1:]))
	if err != nil {
		t.Fatal(err)
	}
	if got.GatewayAccount != f.GatewayAccount || got.Expires != f.Expires ||
		!bytes.Equal(got.Message, f.Message) || !bytes.Equal(got.Signature, f.Signature) {
		t.Fatal("the frame does not survive a round trip")
	}
}

// A length outside the bounds is refused before any buffer of that size is made.
func TestReadRefusesALengthOutsideTheBounds(t *testing.T) {
	for _, n := range []uint16{0, FixedLen - 1, MaxMessageLen + 1, 0xffff} {
		hdr := make([]byte, 32+8+2)
		binary.BigEndian.PutUint16(hdr[40:42], n)
		_, err := ReadAfterKind(bytes.NewReader(hdr))
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("length %d: want ErrMalformed, got %v", n, err)
		}
	}
}

func TestParseMessageNeedsExactlyTheDeclaredLength(t *testing.T) {
	good := vectorMessage()
	f, err := ParseMessage(good)
	if err != nil {
		t.Fatal(err)
	}
	if f.Lease != 4294967401 || f.Block != 100 || f.Address != "203.0.113.7:8443" {
		t.Fatalf("fields: %+v", f)
	}
	if _, err := ParseMessage(append(append([]byte{}, good...), 0)); !errors.Is(err, ErrMalformed) {
		t.Fatal("a trailing byte must be refused")
	}
	if _, err := ParseMessage(good[:len(good)-1]); !errors.Is(err, ErrMalformed) {
		t.Fatal("a short message must be refused")
	}
	empty := append([]byte{}, good[:FixedLen]...)
	binary.BigEndian.PutUint16(empty[144:146], 0)
	if _, err := ParseMessage(empty); !errors.Is(err, ErrMalformed) {
		t.Fatal("an empty host name must be refused")
	}
}

func TestValidateRefusesExpiredAndDistantExpiries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	if err := Validate(uint64(now.Unix()), now); err != nil {
		t.Fatalf("an expiry at now is still valid: %v", err)
	}
	if err := Validate(uint64(now.Unix())-1, now); err == nil {
		t.Fatal("an expired challenge must be refused")
	}
	if err := Validate(uint64(now.Add(MaxLifetime+time.Second).Unix()), now); err == nil {
		t.Fatal("an expiry beyond MaxLifetime must be refused")
	}
}

// The auth message and its signature are fixed bytes: the Rust gate checks the same vector.
func TestAuthVectorIsFixed(t *testing.T) {
	key := vectorKey()
	pub := key.Public().(ed25519.PublicKey)
	var acc [32]byte
	copy(acc[:], bytes.Repeat([]byte{0x55}, 32))
	auth := AuthMessage(acc, pub, 1_800_000_000, vectorMessage())
	if hex.EncodeToString(auth) != vectorAuthMessageHex {
		t.Fatalf("auth message changed:\n%x", auth)
	}
	if hex.EncodeToString(ed25519.Sign(key, auth)) != vectorSignatureHex {
		t.Fatal("signature over the auth vector changed")
	}
}
