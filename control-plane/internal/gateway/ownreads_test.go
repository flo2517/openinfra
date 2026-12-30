package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/ownname"
)

// countHeads counts the head reads of in: every request that reads the chain starts with one.
func countHeads(in *OwnIntake) *int {
	reads := new(int)
	head := in.cfg.Head
	in.cfg.Head = func(ctx context.Context) (string, uint64, error) {
		*reads++
		return head(ctx)
	}
	return reads
}

func statusBody(t *testing.T, f *ownFixture, name string, lease uint64, at time.Time) []byte {
	t.Helper()
	msg, err := ownname.StatusMessage(name, lease, f.genesis, f.gateway, at.Unix())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := f.priv.Sign(ownname.StatusContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(OwnStatusRequest{
		Name: name, Lease: lease, Genesis: hex.EncodeToString(f.genesis[:]), Gateway: hex.EncodeToString(f.gateway[:]),
		IssuedAt: at.Unix(), Key: hex.EncodeToString(f.priv.PublicKey()), Signature: hex.EncodeToString(sig),
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// One signing key has one budget over the three routes that read the chain. Past it, a request is
// answered 429 with no read, and a minute later the key has its budget again.
func TestOneKeyHasOneReadBudgetOverEveryRoute(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	now := time.Unix(1_800_000_000, 0)
	in.cfg.Now = func() time.Time { return now }
	reads := countHeads(in)
	const name = "app.example.com"
	send := func(route string) int {
		switch route {
		case "/v2/pair":
			return postTo(t, in.Handler(), route, pairOf(t, f, name, 1, 4000, 1, 5000))
		case "/v2/status":
			return postTo(t, in.Handler(), route, statusBody(t, f, name, 7, now))
		default:
			return postTo(t, in.Handler(), route, f.declaration(t, name, 7, 1))
		}
	}
	routes := []string{"/v2/pair", "/v2/status", "/v2/ingress"}
	for i := 0; i < maxReadsPerKeyMinute; i++ {
		if code := send(routes[i%3]); code == http.StatusTooManyRequests && i < maxLookupsPerAccountMinute {
			t.Fatalf("request %d on %s was refused", i+1, routes[i%3])
		}
	}
	before := *reads
	for _, route := range routes {
		if code := send(route); code != http.StatusTooManyRequests {
			t.Fatalf("%s past the key's budget answered %d", route, code)
		}
	}
	if *reads != before {
		t.Fatalf("a refused request made %d chain reads", *reads-before)
	}
	now = now.Add(time.Minute)
	if code := send("/v2/status"); code == http.StatusTooManyRequests {
		t.Fatal("the key has no budget a minute later")
	}
}

// Strangers who spend all of their part don't stop a customer whose lease this gateway has seen,
// also after a restart.
func TestStrangersCannotSpendTheCustomersReads(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	f.statePath = filepath.Join(t.TempDir(), "own-state.json")
	in := f.intake(t, true)
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, "app.example.com", 1, 4000, 1, 5000)); code != http.StatusNoContent {
		t.Fatalf("the customer's pair answered %d", code)
	}
	for _, run := range []string{"running", "restarted"} {
		if run == "restarted" {
			in = f.intake(t, true)
		}
		now := time.Now()
		for k := 0; k <= maxReadsPerMinute/maxReadsPerKeyMinute; k++ {
			for i := 0; i < maxReadsPerKeyMinute; i++ {
				in.reads.take([]byte{byte(k), byte(k >> 8), 'k'}, now)
			}
		}
		if code := in.reads.take([]byte("a new key"), now); code != http.StatusTooManyRequests {
			t.Fatalf("%s: a stranger past the total answered %d", run, code)
		}
		if code := postTo(t, in.Handler(), "/v2/status", statusBody(t, f, "app.example.com", 7, now)); code != http.StatusOK {
			t.Fatalf("%s: the customer was answered %d while strangers had spent their part", run, code)
		}
	}
}

// The table of keys stays small however many keys come.
func TestTheReadBudgetsTableStaysSmall(t *testing.T) {
	var b readBudget
	now := time.Unix(1_800_000_000, 0)
	for m := 0; m < 20; m++ {
		for k := 0; k < 1000; k++ {
			b.take([]byte{byte(k), byte(k >> 8), byte(m), 'k'}, now)
		}
		now = now.Add(time.Minute)
	}
	if len(b.keys) > 4*maxReadsPerMinute+1 {
		t.Fatalf("%d keys kept", len(b.keys))
	}
}
