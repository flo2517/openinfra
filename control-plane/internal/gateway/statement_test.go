package gateway

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/providerkey"
)

// relayStatement plays the relay for one statement request: it verifies the gateway's signature and answers
// with stmt (nil is a refusal).
func relayStatement(t *testing.T, server net.Conn, transportKey ed25519.PublicKey, stmt []byte) {
	t.Helper()
	defer server.Close()
	var k [1]byte
	if _, err := server.Read(k[:]); err != nil || k[0] != challengeframe.StatementKind {
		t.Errorf("want a statement request, got %v", k)
		return
	}
	req, err := challengeframe.ReadStatementRequestAfterKind(server)
	if err != nil {
		t.Errorf("read request: %v", err)
		return
	}
	if !challengeframe.VerifyStatementRequest(transportKey, req) {
		_, _ = server.Write([]byte{0, 0})
		return
	}
	reply, err := challengeframe.EncodeStatementReply(stmt)
	if err != nil {
		t.Errorf("encode reply: %v", err)
		return
	}
	_, _ = server.Write(reply)
}

func transportFor(seed byte) Transport {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	var acct [32]byte
	copy(acct[:], key.Public().(ed25519.PublicKey))
	return Transport{Account: acct, Key: key}
}

func TestFetchStatementVerifiesAndPinsNothing(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 0x11
	st, raw, pub := statementFor2(t, 7, genesis)
	tr := transportFor(9)
	fp := Fingerprint(pub)

	client, server := net.Pipe()
	go relayStatement(t, server, tr.Key.Public().(ed25519.PublicKey), raw)
	got, err := FetchStatement(client, tr, 5, time.Now(), genesis, v2Account, providerkey.ChainKey{Present: st.Ed25519, Rotations: 2}, fp)
	if err != nil {
		t.Fatalf("a verified statement must be accepted: %v", err)
	}
	if !bytes.Equal(got, pub) {
		t.Fatal("the returned key must be the composite key")
	}
}

func TestFetchStatementRefusesWrongKeysAndMissingReplies(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 0x11
	st, raw, pub := statementFor2(t, 7, genesis)
	tr := transportFor(9)
	fp := Fingerprint(pub)
	now := time.Now()

	var other [32]byte
	other[0] = 0x42
	client, server := net.Pipe()
	go relayStatement(t, server, tr.Key.Public().(ed25519.PublicKey), raw)
	if _, err := FetchStatement(client, tr, 5, now, genesis, v2Account, providerkey.ChainKey{Present: other, Rotations: 2}, fp); !errors.Is(err, providerkey.ErrNotChainKey) {
		t.Fatalf("want ErrNotChainKey, got %v", err)
	}

	// The counter and the account are the chain's too: a statement for an older counter, or for another
	// account, is refused even when its key is the one in force.
	client, server = net.Pipe()
	go relayStatement(t, server, tr.Key.Public().(ed25519.PublicKey), raw)
	if _, err := FetchStatement(client, tr, 5, now, genesis, v2Account, providerkey.ChainKey{Present: st.Ed25519, Rotations: 3}, fp); !errors.Is(err, providerkey.ErrCounter) {
		t.Fatalf("want ErrCounter for a counter the chain does not have, got %v", err)
	}
	client, server = net.Pipe()
	go relayStatement(t, server, tr.Key.Public().(ed25519.PublicKey), raw)
	var otherAccount [32]byte
	otherAccount[0] = 0x55
	if _, err := FetchStatement(client, tr, 5, now, genesis, otherAccount, providerkey.ChainKey{Present: st.Ed25519, Rotations: 2}, fp); !errors.Is(err, providerkey.ErrAccount) {
		t.Fatalf("want ErrAccount, got %v", err)
	}

	client, server = net.Pipe()
	go relayStatement(t, server, tr.Key.Public().(ed25519.PublicKey), raw)
	var wrongFP [32]byte
	wrongFP[0] = 1
	if _, err := FetchStatement(client, tr, 5, now, genesis, v2Account, providerkey.ChainKey{Present: st.Ed25519, Rotations: 2}, wrongFP); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("a key that does not hash to the record's fingerprint must be refused, got %v", err)
	}

	client, server = net.Pipe()
	go relayStatement(t, server, tr.Key.Public().(ed25519.PublicKey), nil)
	if _, err := FetchStatement(client, tr, 5, now, genesis, v2Account, providerkey.ChainKey{Present: st.Ed25519, Rotations: 2}, fp); !errors.Is(err, ErrNoStatement) {
		t.Fatalf("a refusal must be ErrNoStatement, got %v", err)
	}
}

// statementFor2 signs with a composite seed of one repeated byte and returns the composite public key too.
// v2Account is the account the version 2 fixtures are made for.
var v2Account = [32]byte{0x44}

// statementFor2 makes a version 2 statement for the key from seed, at counter 2, for v2Account.
func statementFor2(t *testing.T, seed byte, genesis [32]byte) (providerkey.StatementV2, []byte, []byte) {
	t.Helper()
	k, err := compositesig.NewPrivateKey(compositesig.Composite65, bytes.Repeat([]byte{seed}, 64))
	if err != nil {
		t.Fatal(err)
	}
	st, err := providerkey.SignV2(k, genesis, v2Account, 2)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := providerkey.EncodeV2(st)
	if err != nil {
		t.Fatal(err)
	}
	return st, raw, k.PublicKey()
}

func TestPinStoreFirstSightSameKeyAndTheWindow(t *testing.T) {
	var genesis, account [32]byte
	genesis[0], account[0] = 1, 2
	chain := bytes.Repeat([]byte{5}, 32)
	a := bytes.Repeat([]byte{0xA}, 1984)
	b := bytes.Repeat([]byte{0xB}, 1984)
	clock := time.Unix(1_800_000_000, 0)
	s := newPinStore(filepath.Join(t.TempDir(), "pins.json"), func() time.Time { return clock })

	out, err := s.Commit(genesis, account, chain, a)
	if err != nil || !out.First {
		t.Fatalf("a first sight pins: out=%+v err=%v", out, err)
	}
	if out, err := s.Commit(genesis, account, chain, a); err != nil || !out.Unchanged {
		t.Fatalf("the same key is a no-op: out=%+v err=%v", out, err)
	}
	out, err = s.Commit(genesis, account, chain, b)
	if err != nil || !out.Replaced || out.OldFP != Fingerprint(a) || out.NewFP != Fingerprint(b) {
		t.Fatalf("a changed key replaces once, with both fingerprints: out=%+v err=%v", out, err)
	}
	if _, err := s.Commit(genesis, account, chain, a); !errors.Is(err, ErrReplaceLimited) {
		t.Fatalf("a second replacement within the window is refused, got %v", err)
	}
	if got, _, ok, _ := s.Pinned(genesis, account); !ok || !bytes.Equal(got, b) {
		t.Fatal("a refused replacement must leave the pin as it was")
	}
	clock = clock.Add(ReplaceWindow)
	if out, err := s.Commit(genesis, account, chain, a); err != nil || !out.Replaced {
		t.Fatalf("after the window a replacement is allowed again: out=%+v err=%v", out, err)
	}
}

func TestPinStoreLimitSurvivesARestartAndARotatedChainKeyReplacesTheEntry(t *testing.T) {
	var genesis, account [32]byte
	genesis[0], account[0] = 1, 3
	path := filepath.Join(t.TempDir(), "pins.json")
	clock := time.Unix(1_800_000_000, 0)
	now := func() time.Time { return clock }
	a := bytes.Repeat([]byte{0xA}, 1984)
	b := bytes.Repeat([]byte{0xB}, 1984)
	s := newPinStore(path, now)
	if _, err := s.Commit(genesis, account, bytes.Repeat([]byte{5}, 32), a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(genesis, account, bytes.Repeat([]byte{5}, 32), b); err != nil {
		t.Fatal(err)
	}

	restarted := newPinStore(path, now)
	if _, err := restarted.Commit(genesis, account, bytes.Repeat([]byte{5}, 32), a); !errors.Is(err, ErrReplaceLimited) {
		t.Fatalf("the window must survive a restart, got %v", err)
	}

	// The chain's key rotated. The new key's pin replaces the old entry; no stale entry is kept.
	if _, err := restarted.Commit(genesis, account, bytes.Repeat([]byte{6}, 32), b); !errors.Is(err, ErrReplaceLimited) {
		t.Fatalf("a rotated chain key is also a replacement, so the window applies: %v", err)
	}
	clock = clock.Add(ReplaceWindow)
	out, err := restarted.Commit(genesis, account, bytes.Repeat([]byte{6}, 32), b)
	if err != nil || !out.Replaced {
		t.Fatalf("after the window the rotated key is pinned: out=%+v err=%v", out, err)
	}
	_, ch, ok, _ := restarted.Pinned(genesis, account)
	if !ok || !bytes.Equal(ch, bytes.Repeat([]byte{6}, 32)) {
		t.Fatal("the pin must follow the rotated chain key, not keep the old one")
	}
}

func TestPinStoreKeepsEveryAccountUnderParallelFirstSights(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1
	s := newPinStore(filepath.Join(t.TempDir(), "pins.json"), time.Now)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var account [32]byte
			account[0] = byte(i + 1)
			if _, err := s.Commit(genesis, account, bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{byte(i + 1)}, 1984)); err != nil {
				t.Errorf("commit %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < 16; i++ {
		var account [32]byte
		account[0] = byte(i + 1)
		if _, _, ok, err := s.Pinned(genesis, account); err != nil || !ok {
			t.Fatalf("account %d lost its pin under parallel first sights: ok=%v err=%v", i, ok, err)
		}
	}
}
