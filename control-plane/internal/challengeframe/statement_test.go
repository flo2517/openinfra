package challengeframe

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/providerkey"
	"golang.org/x/crypto/blake2b"
)

const statementVector = "testdata/statement-wire.json"

type statementVec struct {
	ProviderSeedHex string `json:"provider_seed_hex"`
	GenesisHex      string `json:"genesis_hex"`
	AccountHex      string `json:"account_hex"`
	Rotations       uint64 `json:"rotations"`
	GatewaySeedHex  string `json:"gateway_seed_hex"`
	GatewayHex      string `json:"gateway_account_hex"`
	Lease           uint64 `json:"lease"`
	Expires         uint64 `json:"expires"`
	RequestHex      string `json:"request_hex"`
	StatementHex    string `json:"statement_hex"`
	ReplyHex        string `json:"reply_hex"`
	// The composite public key (1984 bytes) and its key_fingerprint: BLAKE2b-256 of that key.
	CompositePubHex string `json:"composite_public_hex"`
	FingerprintHex  string `json:"fingerprint_hex"`
}

func buildVector(t *testing.T) statementVec {
	t.Helper()
	pseed := bytes.Repeat([]byte{7}, 64)
	gseed := bytes.Repeat([]byte{9}, 32)
	var genesis [32]byte
	copy(genesis[:], bytes.Repeat([]byte{0x11}, 32))
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, pseed)
	if err != nil {
		t.Fatal(err)
	}
	var account [32]byte
	copy(account[:], bytes.Repeat([]byte{0x22}, 32))
	const rotations = 0
	s, err := providerkey.SignV2(key, genesis, account, rotations)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := providerkey.EncodeV2(s)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey()
	fp := blake2b.Sum256(pub)
	gw := ed25519.NewKeyFromSeed(gseed)
	var gwAcct [32]byte
	copy(gwAcct[:], gw.Public().(ed25519.PublicKey))
	req := StatementRequest{GatewayAccount: gwAcct, Lease: 72623859790382856, Expires: 1800000000}
	req.Signature = ed25519.Sign(gw, StatementAuthMessage(gwAcct, req.Expires, req.Lease))
	reqBytes, err := EncodeStatementRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := EncodeStatementReply(stmt)
	if err != nil {
		t.Fatal(err)
	}
	return statementVec{
		ProviderSeedHex: hex.EncodeToString(pseed),
		GenesisHex:      hex.EncodeToString(genesis[:]),
		AccountHex:      hex.EncodeToString(account[:]),
		Rotations:       rotations,
		GatewaySeedHex:  hex.EncodeToString(gseed),
		GatewayHex:      hex.EncodeToString(gwAcct[:]),
		Lease:           req.Lease,
		Expires:         req.Expires,
		RequestHex:      hex.EncodeToString(reqBytes),
		StatementHex:    hex.EncodeToString(stmt),
		ReplyHex:        hex.EncodeToString(reply),
		CompositePubHex: hex.EncodeToString(pub),
		FingerprintHex:  hex.EncodeToString(fp[:]),
	}
}

// TestWriteStatementVector writes the vector when OPENINFRA_WRITE_STATEMENT_VECTOR=1.
func TestWriteStatementVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_STATEMENT_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_STATEMENT_VECTOR=1 to rewrite the vector")
	}
	v := buildVector(t)
	blob, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(statementVector, append(blob, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStatementVectorRoundTrip(t *testing.T) {
	blob, err := os.ReadFile(statementVector)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v statementVec
	if err := json.Unmarshal(blob, &v); err != nil {
		t.Fatal(err)
	}
	// The statement's signature is randomised, so the vector is checked by verifying it, not by
	// rebuilding it: the statement must verify under the provider's own key.
	pubBytes, _ := hex.DecodeString(v.CompositePubHex)
	if len(pubBytes) != 1984 {
		t.Fatalf("the vector's composite key must be 1984 bytes, got %d", len(pubBytes))
	}
	if fp := blake2b.Sum256(pubBytes); hex.EncodeToString(fp[:]) != v.FingerprintHex {
		t.Fatal("the vector's fingerprint is not BLAKE2b-256 of its composite key")
	}
	stmtBytes, _ := hex.DecodeString(v.StatementHex)
	st, err := providerkey.DecodeV2(stmtBytes)
	if err != nil {
		t.Fatalf("decode statement: %v", err)
	}
	var genesis, account [32]byte
	gb, _ := hex.DecodeString(v.GenesisHex)
	copy(genesis[:], gb)
	ab, _ := hex.DecodeString(v.AccountHex)
	copy(account[:], ab)
	if _, err := providerkey.VerifyV2(st, providerkey.ChainKey{Present: st.Ed25519, Rotations: v.Rotations}, genesis, account); err != nil {
		t.Fatalf("the vector statement does not verify: %v", err)
	}
	reqBytes, _ := hex.DecodeString(v.RequestHex)
	if len(reqBytes) != StatementRequestLen || reqBytes[0] != StatementKind {
		t.Fatalf("request length or kind wrong: %d", len(reqBytes))
	}
	r, err := ReadStatementRequestAfterKind(bytes.NewReader(reqBytes[1:]))
	if err != nil {
		t.Fatal(err)
	}
	gw, _ := hex.DecodeString(v.GatewayHex)
	if !VerifyStatementRequest(gw, r) {
		t.Fatal("the vector request does not verify")
	}
	stmt := stmtBytes
	reply, _ := hex.DecodeString(v.ReplyHex)
	got, err := ReadStatementReply(bytes.NewReader(reply))
	if err != nil || !bytes.Equal(got, stmt) {
		t.Fatalf("reply does not carry the statement: %v", err)
	}
}

func TestStatementRequestRefusals(t *testing.T) {
	var acct [32]byte
	gwKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	req := StatementRequest{GatewayAccount: acct, Lease: 5, Expires: 100}
	req.Signature = ed25519.Sign(gwKey, StatementAuthMessage(acct, 100, 5))
	if !VerifyStatementRequest(gwKey.Public().(ed25519.PublicKey), req) {
		t.Fatal("a fresh request must verify")
	}
	other := req
	other.Lease = 6
	if VerifyStatementRequest(gwKey.Public().(ed25519.PublicKey), other) {
		t.Fatal("a changed lease must not verify under the same signature")
	}
	if _, err := EncodeStatementReply(make([]byte, StatementLen-1)); err == nil {
		t.Fatal("a short statement must be refused")
	}
	if _, err := ReadStatementReply(bytes.NewReader([]byte{0x00, 0x10})); err == nil {
		t.Fatal("a reply of another length must be refused")
	}
	if got, err := ReadStatementReply(bytes.NewReader([]byte{0, 0})); err != nil || got != nil {
		t.Fatal("a zero length is a refusal, not an error")
	}
}
