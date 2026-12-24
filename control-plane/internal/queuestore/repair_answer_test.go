package queuestore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestRepairAnswerBindsEveryField(t *testing.T) {
	var genesis, provider, challenge, hash [32]byte
	genesis[0], provider[0], challenge[0], hash[0] = 1, 2, 3, 4
	queue := []byte("queue-a")
	base := RepairAnswerMessage(genesis, provider, queue, challenge, hash, 7, 100)

	other := func(name string, msg []byte) {
		t.Helper()
		if bytes.Equal(base, msg) {
			t.Fatalf("changing %s must change the signed bytes", name)
		}
	}
	g := genesis
	g[1] = 9
	other("genesis", RepairAnswerMessage(g, provider, queue, challenge, hash, 7, 100))
	p := provider
	p[1] = 9
	other("provider", RepairAnswerMessage(genesis, p, queue, challenge, hash, 7, 100))
	other("queue", RepairAnswerMessage(genesis, provider, []byte("queue-b"), challenge, hash, 7, 100))
	c := challenge
	c[1] = 9
	other("challenge", RepairAnswerMessage(genesis, provider, queue, c, hash, 7, 100))
	h := hash
	h[1] = 9
	other("entry hash", RepairAnswerMessage(genesis, provider, queue, challenge, h, 7, 100))
	other("sequence", RepairAnswerMessage(genesis, provider, queue, challenge, hash, 8, 100))
	other("height", RepairAnswerMessage(genesis, provider, queue, challenge, hash, 7, 101))
	if bytes.Equal(base, ConfirmMessage(genesis, provider, hash, 7, StatusConfirmed)) {
		t.Fatal("a repair answer must not be readable as a send confirmation")
	}
}

func TestRepairAnswerVerifiesOnlyUnderTheNodeKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var genesis, provider, challenge, hash [32]byte
	queue := []byte("q")
	msg := RepairAnswerMessage(genesis, provider, queue, challenge, hash, 1, 50)
	sig := ed25519.Sign(priv, msg)
	if !VerifyRepairAnswer(pub, sig, genesis, provider, queue, challenge, hash, 1, 50) {
		t.Fatal("a correct answer must verify")
	}
	if VerifyRepairAnswer(pub, sig, genesis, provider, queue, challenge, hash, 1, 51) {
		t.Fatal("an answer for another height must not verify")
	}
	var other [32]byte
	other[0] = 5
	if VerifyRepairAnswer(pub, sig, genesis, provider, queue, other, hash, 1, 50) {
		t.Fatal("an answer for another challenge (a replay) must not verify")
	}
	if VerifyRepairAnswer(pub[:31], sig, genesis, provider, queue, challenge, hash, 1, 50) {
		t.Fatal("a short key must not verify")
	}
}
