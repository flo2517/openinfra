package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/storagerecord"
)

func acct(b byte) [32]byte { return [32]byte{b} }

func rec(account byte) storagerecord.Record {
	return storagerecord.Record{Account: acct(account), Address: "10.0.0.1:1"}
}

func TestChooseLogNodesTakesTwoOrThreeAndAtMostOneProvider(t *testing.T) {
	provider := acct(1)
	// Two records of the lease's provider and one other: one provider node is taken, the other is passed over.
	got, err := chooseLogNodes([]storagerecord.Record{rec(1), rec(2), rec(3)}, provider, 3)
	if err != nil {
		t.Fatalf("three usable nodes: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("three nodes are taken when three exist: %d", len(got))
	}
	own := 0
	for _, r := range got {
		if r.Account == provider {
			own++
		}
	}
	if own != 1 {
		t.Fatalf("at most one node is the lease's provider: %d", own)
	}
}

func TestChooseLogNodesRefusesFewerThanTwoOperators(t *testing.T) {
	provider := acct(1)
	if _, err := chooseLogNodes([]storagerecord.Record{rec(1), rec(1)}, provider, 3); err == nil {
		t.Fatal("one account listed twice is one node, and a grant with one node is refused")
	}
	if _, err := chooseLogNodes([]storagerecord.Record{rec(1), rec(2)}, provider, 3); err != nil {
		t.Fatalf("the provider and one other is two nodes: %v", err)
	}
	if got, err := chooseLogNodes([]storagerecord.Record{rec(2), rec(3), rec(4), rec(5)}, provider, 9); err != nil || len(got) != maxLogNodes {
		t.Fatalf("at most %d nodes: %d, %v", maxLogNodes, len(got), err)
	}
}

func TestTheLogGrantFrameVerifiesAsTheConsumersAndNoOthers(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	consumer := ed25519.NewKeyFromSeed(seed)
	var consumerAccount [32]byte
	copy(consumerAccount[:], consumer.Public().(ed25519.PublicKey))
	var genesis [32]byte
	genesis[0] = 9
	const lease = 42
	frame, putSig := buildLogGrantFrame(consumer, genesis, lease, 1000, []byte("sealed grant"))
	notAfter, sealed, ok := envelopesig.LogGrant.VerifyFrame(genesis, lease, frame, consumerAccount)
	if !ok || notAfter != 1000 || string(sealed) != "sealed grant" {
		t.Fatalf("the frame verifies for its consumer: ok=%v notAfter=%d", ok, notAfter)
	}
	if !envelopesig.LogGrant.VerifyPut(genesis, lease, frame, consumerAccount, putSig) {
		t.Fatal("the PUT verifies for its consumer")
	}
	var stranger [32]byte
	stranger[0] = 3
	if envelopesig.LogGrant.VerifyPut(genesis, lease, frame, stranger, putSig) {
		t.Fatal("the PUT does not verify for another account")
	}
	if envelopesig.LogGrant.VerifyPut(genesis, lease+1, frame, consumerAccount, putSig) {
		t.Fatal("the PUT is bound to its lease")
	}
}

func TestTheLogGrantIsSealedToTheProviderOnly(t *testing.T) {
	pub, priv, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var genesis [32]byte
	grant := []byte("the grant bytes")
	sealed, err := sealLogGrant(pub, genesis, 42, grant)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := hybridkem.Open(priv, logGrantSealInfo(genesis, 42), sealed)
	if err != nil || !bytes.Equal(plain, grant) {
		t.Fatalf("the provider opens the grant: %v", err)
	}
	if _, err := hybridkem.Open(priv, logGrantSealInfo(genesis, 43), sealed); err == nil {
		t.Fatal("the grant does not open under another lease's info")
	}
	if _, err := sealLogGrant(pub, genesis, 42, nil); err == nil {
		t.Fatal("an empty grant is refused")
	}
}

func TestThePartIsPutOnTheLogGrantRoute(t *testing.T) {
	var gotPath, gotSig, gotMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		gotSig = r.Header.Get(envelopesig.SignatureHeader)
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	status, err := putLogGrantPart(context.Background(), server.Client(), server.URL, 42, []byte("frame"), []byte{0x00, 0x01})
	if err != nil || status != http.StatusCreated {
		t.Fatalf("the PUT answers: %d, %v", status, err)
	}
	if gotMethod != http.MethodPut || gotPath != "/envelopes/42/log-grant" || gotSig != "0001" {
		t.Fatalf("the PUT goes to the log-grant route: %s %s sig=%s", gotMethod, gotPath, gotSig)
	}
}

// The draw keeps every record and does not always start from the same one, so no customer is given the
// first nodes of the listing every time.
func TestShuffledRecordsKeepEveryRecordAndVaryTheOrder(t *testing.T) {
	rec := func(b byte) storagerecord.Record { return storagerecord.Record{Account: [32]byte{b}} }
	in := []storagerecord.Record{rec(1), rec(2), rec(3), rec(4), rec(5), rec(6)}
	firsts := map[byte]bool{}
	for i := 0; i < 40; i++ {
		out, err := shuffledRecords(in)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[byte]bool{}
		for _, r := range out {
			seen[r.Account[0]] = true
		}
		if len(seen) != len(in) {
			t.Fatalf("a draw lost or repeated a record: %v", out)
		}
		firsts[out[0].Account[0]] = true
	}
	if len(firsts) < 3 {
		t.Fatalf("40 draws started from only %d different records", len(firsts))
	}
	if in[0].Account[0] != 1 {
		t.Fatal("the draw changed the caller's slice")
	}
}
