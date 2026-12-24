package storagedirectory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/storagerecord"
)

type fakeMailbox struct {
	name       string
	records    [][]byte
	incomplete bool
	down       bool
}

func (m *fakeMailbox) String() string { return m.name }

func (m *fakeMailbox) Get(_ context.Context, path string, _ url.Values, _ int64) (int, []byte, error) {
	if m.down {
		return 0, nil, errors.New("refused")
	}
	if account, ok := strings.CutPrefix(path, "/storage-records/"); ok {
		for _, wire := range m.records {
			if hex.EncodeToString(wire[36:68]) == account {
				return 200, wire, nil
			}
		}
		return 404, nil, nil
	}
	answer := page{Records: []string{}, Complete: !m.incomplete}
	for _, wire := range m.records {
		answer.Records = append(answer.Records, hex.EncodeToString(wire))
	}
	body, err := json.Marshal(answer)
	return 200, body, err
}

type provider struct {
	account [32]byte
	key     ed25519.PrivateKey
}

func newProvider(t *testing.T, account byte) provider {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return provider{[32]byte{account}, key}
}

func (p provider) sign(t *testing.T, address string, at time.Time) []byte {
	t.Helper()
	wire, err := storagerecord.Record{
		ChainGenesis: [32]byte{9}, Account: p.account,
		PublicKey: [32]byte(p.key.Public().(ed25519.PublicKey)),
		SignedAt:  uint64(at.Unix()), Address: address,
	}.Sign(p.key)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func directory(mailboxes []Mailbox, providers ...provider) *Directory {
	live := map[[32]byte]blockchainbridge.LiveProvider{}
	for _, p := range providers {
		live[p.account] = blockchainbridge.LiveProvider{Key: [32]byte(p.key.Public().(ed25519.PublicKey))}
	}
	return &Directory{
		Mailboxes: mailboxes, Genesis: [32]byte{9},
		Providers: func(context.Context) (map[[32]byte]blockchainbridge.LiveProvider, error) { return live, nil },
	}
}

func TestAListIsTheNewestRecordOfEachProviderAndSaysWhatItMayLack(t *testing.T) {
	now := time.Now()
	a, b := newProvider(t, 1), newProvider(t, 2)
	// gone is not in the chain's list; rotated signs with a key that is no longer its own.
	gone, rotated := newProvider(t, 3), newProvider(t, 4)
	old, fresh := a.sign(t, "a.example:1", now.Add(-time.Hour)), a.sign(t, "a.example:2", now)
	stale := rotated.sign(t, "r.example:1", now)
	rotated.key = newProvider(t, 4).key

	whole := &fakeMailbox{name: "one", records: [][]byte{fresh, b.sign(t, "b.example:1", now)}}
	d := directory([]Mailbox{whole, &fakeMailbox{name: "two", records: whole.records}}, a, b, rotated)
	listing, err := d.List(context.Background())
	if err != nil || len(listing.Records) != 2 || listing.Records[0].Address != "a.example:2" || len(listing.Problems) != 0 {
		t.Fatalf("mailboxes that agree: %+v, %v", listing, err)
	}

	behind := &fakeMailbox{name: "behind", records: [][]byte{old, gone.sign(t, "g.example:1", now), stale}, incomplete: true}
	d = directory([]Mailbox{behind, whole, &fakeMailbox{name: "down", down: true}}, a, b, rotated)
	listing, err = d.List(context.Background())
	if err != nil || len(listing.Records) != 2 || listing.Records[0].Address != "a.example:2" {
		t.Fatalf("mailboxes that differ: %+v, %v", listing, err)
	}
	said := strings.Join(listing.Problems, "\n")
	for _, want := range []string{
		"behind: says its list is not complete", "behind: 2 record(s) did not check out",
		"behind: lacks 1 of the 2", "behind: gives an older address for 1", "down: did not answer",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("problems lack %q:\n%s", want, said)
		}
	}

	if _, err := directory([]Mailbox{&fakeMailbox{name: "down", down: true}}, a).List(context.Background()); err == nil {
		t.Fatal("no mailbox answered, and the list is empty without an error")
	}
}

func TestLocateTakesTheNewestRecordThatChecksOut(t *testing.T) {
	now := time.Now()
	a, stranger := newProvider(t, 1), newProvider(t, 2)
	mailboxes := []Mailbox{
		&fakeMailbox{name: "old", records: [][]byte{a.sign(t, "a.example:1", now.Add(-time.Hour))}},
		&fakeMailbox{name: "new", records: [][]byte{a.sign(t, "a.example:2", now)}},
	}
	d := directory(mailboxes, a)
	address, signedAt, err := d.Locate(context.Background(), a.account)
	if err != nil || address != "a.example:2" || signedAt != uint64(now.Unix()) {
		t.Fatalf("located %q at %d, %v", address, signedAt, err)
	}
	if _, _, err := d.Locate(context.Background(), stranger.account); !errors.Is(err, ErrNoRecord) {
		t.Fatalf("an account with no record: %v", err)
	}
}

func TestOnlyPublicAddressesAreDialledOutsideDevelopment(t *testing.T) {
	ctx := context.Background()
	if target, err := Resolve(ctx, "8.8.8.8:50060", false); err != nil || target != "8.8.8.8:50060" {
		t.Fatalf("a public address: %q, %v", target, err)
	}
	for _, private := range []string{"127.0.0.1:1", "10.1.2.3:1", "[::1]:1", "169.254.169.254:80", "localhost:1"} {
		if target, err := Resolve(ctx, private, false); err == nil {
			t.Errorf("%s resolved to %s", private, target)
		}
	}
	if _, err := Resolve(ctx, "127.0.0.1:1", true); err != nil {
		t.Fatalf("development: %v", err)
	}
}
