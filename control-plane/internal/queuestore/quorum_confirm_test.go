package queuestore

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

var (
	testGenesis  = [32]byte{0x67, 0x01}
	otherGenesis = [32]byte{0x67, 0x02}
	testHash     = [32]byte{0xaa, 0x01}
	otherHash    = [32]byte{0xbb, 0x02}
)

type replica struct {
	priv ed25519.PrivateKey
	pub  [32]byte
}

func newReplica(seed byte) replica {
	var s [32]byte
	s[0] = seed
	priv := ed25519.NewKeyFromSeed(s[:])
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return replica{priv: priv, pub: pub}
}

// reply is a signed answer for the replica's own provider (the provider it lists itself as).
func (r replica) reply(genesis, hash [32]byte, seq uint64, status byte) ReplicaReply {
	return r.replyFor(r.pub, genesis, hash, seq, status)
}

// replyFor is a signed answer that the node signs for the given provider (QG47).
func (r replica) replyFor(provider, genesis, hash [32]byte, seq uint64, status byte) ReplicaReply {
	return ReplicaReply{Key: r.pub, EntryHash: hash, Sequence: seq, Status: status,
		Signature: ed25519.Sign(r.priv, ConfirmMessage(genesis, provider, hash, seq, status))}
}

func (r replica) ok(seq uint64) ReplicaReply {
	return r.reply(testGenesis, testHash, seq, StatusConfirmed)
}

// keysOf lists each replica as its own provider: distinct providers, so one vote each.
func keysOf(rs ...replica) []ReplicaRef {
	out := make([]ReplicaRef, 0, len(rs))
	for _, r := range rs {
		out = append(out, ReplicaRef{Key: r.pub, Provider: r.pub})
	}
	return out
}

// S6: W=3 distinct durable, caught-up, signed replies confirm.
func TestConfirmNeedsWDistinctDurableReplies(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	set := keysOf(a, b, c)
	ok := []ReplicaReply{a.ok(7), b.ok(7), c.ok(7)}
	if err := ConfirmAppend(3, testGenesis, set, testHash, 7, ok); err != nil {
		t.Fatalf("three confirmed replies must confirm W=3: %v", err)
	}
	mem := c.reply(testGenesis, testHash, 7, StatusCaught) // in memory only
	if err := ConfirmAppend(3, testGenesis, set, testHash, 7, []ReplicaReply{a.ok(7), b.ok(7), mem}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("an in-memory reply must not confirm: %v", err)
	}
}

// S7: a recovering replica (not caught up) does not vote.
func TestRecoveringReplicaDoesNotVote(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	rec := c.reply(testGenesis, testHash, 7, StatusDurable)
	if err := ConfirmAppend(3, testGenesis, keysOf(a, b, c), testHash, 7, []ReplicaReply{a.ok(7), b.ok(7), rec}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("a recovering replica must not count toward W: %v", err)
	}
}

// QG22: the status is signed. Flipping the bits of a signed reply, or relabelling a
// durable-only reply as confirmed, does not vote.
func TestStatusIsSigned(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	set := keysOf(a, b, c)
	relabelled := c.reply(testGenesis, testHash, 7, StatusDurable)
	relabelled.Status = StatusConfirmed // the signature was made over StatusDurable
	if err := ConfirmAppend(3, testGenesis, set, testHash, 7, []ReplicaReply{a.ok(7), b.ok(7), relabelled}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("a relabelled status must not vote: %v", err)
	}
}

// QG22: a reply signed for another genesis (another queue's chain) does not vote.
func TestReplyFromAnotherChainDoesNotVote(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	foreign := c.reply(otherGenesis, testHash, 7, StatusConfirmed)
	if err := ConfirmAppend(3, testGenesis, keysOf(a, b, c), testHash, 7, []ReplicaReply{a.ok(7), b.ok(7), foreign}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("a reply for another chain must not vote: %v", err)
	}
}

// One replica answering three times is one vote.
func TestOneReplicaRepeatedIsOneVote(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	replies := []ReplicaReply{a.ok(7), a.ok(7), a.ok(7)}
	if err := ConfirmAppend(3, testGenesis, keysOf(a, b, c), testHash, 7, replies); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("one replica three times must not reach W=3: %v", err)
	}
}

// Replies for other entries do not count.
func TestRepliesForOtherEntriesDoNotCount(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	replies := []ReplicaReply{a.ok(7), b.reply(testGenesis, otherHash, 7, StatusConfirmed), c.ok(8)}
	if err := ConfirmAppend(3, testGenesis, keysOf(a, b, c), testHash, 7, replies); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("replies for other entries must not count: %v", err)
	}
}

// An outsider key, a bad signature and an error do not vote.
func TestOutsiderBadSignatureAndErrorDoNotVote(t *testing.T) {
	a, b, c, outsider := newReplica(1), newReplica(2), newReplica(3), newReplica(9)
	set := keysOf(a, b, c)
	bad := c.ok(7)
	bad.Signature[0] ^= 1
	failed := c.ok(7)
	failed.Err = errors.New("disk full")
	for name, r := range map[string]ReplicaReply{
		"outsider": outsider.ok(7),
		"bad sig":  bad,
		"error":    failed,
	} {
		if err := ConfirmAppend(3, testGenesis, set, testHash, 7, []ReplicaReply{a.ok(7), b.ok(7), r}); !errors.Is(err, ErrNoQuorum) {
			t.Fatalf("%s must not vote: %v", name, err)
		}
	}
}

// Five distinct votes confirm W=3; W=0 is refused.
func TestExtraVotesAndW(t *testing.T) {
	rs := []replica{newReplica(1), newReplica(2), newReplica(3), newReplica(4), newReplica(5)}
	var set []ReplicaRef
	var replies []ReplicaReply
	for _, r := range rs {
		set = append(set, ReplicaRef{Key: r.pub, Provider: r.pub})
		replies = append(replies, r.ok(7))
	}
	if err := ConfirmAppend(3, testGenesis, set, testHash, 7, replies); err != nil {
		t.Fatalf("five distinct votes must confirm W=3: %v", err)
	}
	if err := ConfirmAppend(0, testGenesis, set, testHash, 7, replies); err == nil {
		t.Fatal("W=0 must be refused")
	}
}

// The shared vector fixes the bytes a replica signs. Any implementation in another
// language must produce the same message_hex for the same inputs.
func TestConfirmMessageVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/queue-confirm-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Cases []struct {
			Genesis    string `json:"genesis"`
			Provider   string `json:"provider"`
			EntryHash  string `json:"entry_hash"`
			Sequence   uint64 `json:"sequence"`
			Status     byte   `json:"status"`
			MessageHex string `json:"message_hex"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	for i, c := range vec.Cases {
		g, _ := hex.DecodeString(c.Genesis)
		h, _ := hex.DecodeString(c.EntryHash)
		if len(g) != 32 || len(h) != 32 {
			t.Fatalf("case %d: genesis and entry_hash must be 32 bytes", i)
		}
		pv, _ := hex.DecodeString(c.Provider)
		if len(pv) != 32 {
			t.Fatalf("case %d: provider must be 32 bytes", i)
		}
		var gg, pp, hh [32]byte
		copy(gg[:], g)
		copy(pp[:], pv)
		copy(hh[:], h)
		if got := hex.EncodeToString(ConfirmMessage(gg, pp, hh, c.Sequence, c.Status)); got != c.MessageHex {
			t.Fatalf("case %d: message %s, want %s", i, got, c.MessageHex)
		}
	}
}

// QG26: one provider with three node keys is one vote, so W=3 is not reached.
func TestOneProviderWithManyKeysIsOneVote(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	prov := [32]byte{0x90}
	set := []ReplicaRef{{Key: a.pub, Provider: prov}, {Key: b.pub, Provider: prov}, {Key: c.pub, Provider: prov}}
	replies := []ReplicaReply{
		a.replyFor(prov, testGenesis, testHash, 7, StatusConfirmed),
		b.replyFor(prov, testGenesis, testHash, 7, StatusConfirmed),
		c.replyFor(prov, testGenesis, testHash, 7, StatusConfirmed),
	}
	if err := ConfirmAppend(3, testGenesis, set, testHash, 7, replies); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("three keys of one provider must count once: %v", err)
	}
	other := newReplica(4)
	set = append(set, ReplicaRef{Key: other.pub, Provider: [32]byte{0x91}})
	replies = append(replies, other.replyFor([32]byte{0x91}, testGenesis, testHash, 7, StatusConfirmed))
	if err := ConfirmAppend(2, testGenesis, set, testHash, 7, replies); err != nil {
		t.Fatalf("two providers must confirm W=2: %v", err)
	}
}

// QG47: a node key listed for two providers does not block the append. Its reply counts only
// for the provider its signature names: the node signs for one provider, and only that one votes.
func TestSharedKeyIsNotRefused(t *testing.T) {
	a := newReplica(1)
	set := []ReplicaRef{{Key: a.pub, Provider: [32]byte{1}}, {Key: a.pub, Provider: [32]byte{2}}}
	reply := a.replyFor([32]byte{1}, testGenesis, testHash, 7, StatusConfirmed)
	if err := ConfirmAppend(1, testGenesis, set, testHash, 7, []ReplicaReply{reply}); err != nil {
		t.Fatalf("a shared key must not block the append: %v", err)
	}
}

// QG47: the vote goes to the provider the signature names. A reply signed for another
// provider that lists the same key does not count for it, and it does not count at all
// unless the signature verifies for a provider in the set.
func TestSharedKeyVotesOnlyForTheProviderItSignsFor(t *testing.T) {
	a, b := newReplica(1), newReplica(2)
	set := []ReplicaRef{{Key: a.pub, Provider: [32]byte{1}}, {Key: a.pub, Provider: [32]byte{2}}, {Key: b.pub, Provider: [32]byte{3}}}
	signedFor1 := a.replyFor([32]byte{1}, testGenesis, testHash, 7, StatusConfirmed)
	signedForOutsider := b.replyFor([32]byte{9}, testGenesis, testHash, 7, StatusConfirmed)
	if err := ConfirmAppend(1, testGenesis, set, testHash, 7, []ReplicaReply{signedForOutsider}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("a signature for a provider outside the set must not vote: %v", err)
	}
	if err := ConfirmAppend(1, testGenesis, set, testHash, 7, []ReplicaReply{signedFor1}); err != nil {
		t.Fatalf("the provider the signature names must vote: %v", err)
	}
	// Provider 2 lists the key too, but the node did not sign for it, so it gets no vote.
	if err := ConfirmAppend(2, testGenesis, set, testHash, 7, []ReplicaReply{signedFor1, signedForOutsider}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("provider 2 must not vote on the key the node signed for provider 1: %v", err)
	}
}

// QG51: a reply with a bad signature, sent first under a replica's key, must not use up
// that key's answer. Anyone can send a reply under a public key, so a forged reply that
// arrives first would otherwise cancel the honest replica's vote, and the write would be
// refused for no fault of the replica.
func TestForgedReplyFirstDoesNotCancelTheHonestVote(t *testing.T) {
	genesis := [32]byte{1}
	entry := [32]byte{2}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var key, provider [32]byte
	copy(key[:], pub)
	provider[0] = 9
	set := []ReplicaRef{{Key: key, Provider: provider}}
	forged := ReplicaReply{Key: key, EntryHash: entry, Sequence: 1, Status: StatusConfirmed, Signature: make([]byte, ed25519.SignatureSize)}
	honest := ReplicaReply{Key: key, EntryHash: entry, Sequence: 1, Status: StatusConfirmed,
		Signature: ed25519.Sign(priv, ConfirmMessage(genesis, provider, entry, 1, StatusConfirmed))}
	if err := ConfirmAppend(1, genesis, set, entry, 1, []ReplicaReply{forged, honest}); err != nil {
		t.Fatalf("the honest reply after a forged one must still vote: %v", err)
	}
}
