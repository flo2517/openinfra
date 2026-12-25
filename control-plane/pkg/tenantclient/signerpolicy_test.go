package tenantclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/signerstatement"
)

type fixture struct {
	provider *compositesig.PrivateKey
	key      [32]byte
	account  [32]byte
	genesis  [32]byte
	tenant   [32]byte
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	provider, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	image, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	f.provider = provider
	copy(f.key[:], provider.PublicKey()[:32])
	f.account = [32]byte{9}
	f.genesis = [32]byte{7}
	f.tenant = TenantSignerKeyID(image.PublicKey())
	return f
}

func (f fixture) statement(t *testing.T, enforces bool, issued, expires uint64) []byte {
	t.Helper()
	wire, err := signerstatement.Encode(f.provider, signerstatement.Statement{
		Genesis: f.genesis, Account: f.account, PolicyVersion: signerstatement.PolicyVersion,
		Issued: issued, Expires: expires, Enforces: enforces,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func serve(t *testing.T, body []byte, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/signer-statements/") {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
}

func TestAnEnforcingStatementPassesTheCheck(t *testing.T) {
	f := newFixture(t)
	srv := serve(t, f.statement(t, true, 1000, 2000), http.StatusOK)
	defer srv.Close()
	policy, err := BuildSignerPolicy("any", [][32]byte{f.tenant})
	if err != nil {
		t.Fatal(err)
	}
	_, err = CheckSignerPolicy(context.Background(), srv.Client(), policy, f.tenant, f.key, f.account, f.genesis, []string{srv.URL}, 1500)
	if err != nil {
		t.Fatalf("an enforcing, valid statement must pass: %v", err)
	}
}

func TestEveryFailureRefusesAsNotEnforcing(t *testing.T) {
	f := newFixture(t)
	policy, _ := BuildSignerPolicy("any", [][32]byte{f.tenant})
	cases := map[string]struct {
		body   []byte
		status int
		now    uint64
	}{
		"not served": {nil, http.StatusNotFound, 1500},
		"expired":    {f.statement(t, true, 1000, 2000), http.StatusOK, 2000},
		"says no":    {f.statement(t, false, 1000, 2000), http.StatusOK, 1500},
		"garbage":    {[]byte("nope"), http.StatusOK, 1500},
	}
	for name, c := range cases {
		srv := serve(t, c.body, c.status)
		_, err := CheckSignerPolicy(context.Background(), srv.Client(), policy, f.tenant, f.key, f.account, f.genesis, []string{srv.URL}, c.now)
		srv.Close()
		if !errors.Is(err, ErrNotEnforcing) {
			t.Fatalf("%s: want ErrNotEnforcing, got %v", name, err)
		}
	}
}

func TestNoMailboxOrAnUnnamedTenantKeyRefuse(t *testing.T) {
	f := newFixture(t)
	policy, _ := BuildSignerPolicy("any", [][32]byte{f.tenant})
	if _, err := CheckSignerPolicy(context.Background(), nil, policy, f.tenant, f.key, f.account, f.genesis, nil, 1500); !errors.Is(err, ErrNotEnforcing) {
		t.Fatalf("no mailbox: %v", err)
	}
	var other [32]byte
	other[0] = 1
	if _, err := CheckSignerPolicy(context.Background(), nil, policy, other, f.key, f.account, f.genesis, []string{"http://x"}, 1500); err == nil {
		t.Fatal("a tenant key the policy does not name must be refused")
	}
}

func TestBuildSignerPolicyRefusesBadShapes(t *testing.T) {
	a := [32]byte{1}
	if _, err := BuildSignerPolicy("some", [][32]byte{a}); err == nil {
		t.Fatal("an unknown mode is refused")
	}
	if _, err := BuildSignerPolicy("any", nil); err == nil {
		t.Fatal("no signers is refused")
	}
	if _, err := BuildSignerPolicy("any", [][32]byte{a, a}); err == nil {
		t.Fatal("a repeated signer is refused")
	}
}

func TestAMajorityAcceptsWithOneMailboxDown(t *testing.T) {
	f := newFixture(t)
	policy, err := BuildSignerPolicy("any", [][32]byte{f.tenant})
	if err != nil {
		t.Fatal(err)
	}
	good := f.statement(t, true, 1000, 2000)
	up1, up2 := serve(t, good, http.StatusOK), serve(t, good, http.StatusOK)
	down := serve(t, nil, http.StatusServiceUnavailable)
	defer up1.Close()
	defer up2.Close()
	defer down.Close()
	unanswered, err := CheckSignerPolicy(context.Background(), up1.Client(), policy, f.tenant, f.key, f.account, f.genesis,
		[]string{up1.URL, up2.URL, down.URL}, 1500)
	if err != nil {
		t.Fatalf("two of three enforcing must pass: %v", err)
	}
	if len(unanswered) != 1 || unanswered[0] != down.URL {
		t.Fatalf("the mailbox that did not answer must be named: %v", unanswered)
	}
}

func TestAValidContradictionRefusesEvenWithAMajority(t *testing.T) {
	f := newFixture(t)
	policy, err := BuildSignerPolicy("any", [][32]byte{f.tenant})
	if err != nil {
		t.Fatal(err)
	}
	good := f.statement(t, true, 1000, 2000)
	liar := f.statement(t, false, 1000, 2000)
	up1, up2, contra := serve(t, good, http.StatusOK), serve(t, good, http.StatusOK), serve(t, liar, http.StatusOK)
	defer up1.Close()
	defer up2.Close()
	defer contra.Close()
	_, err = CheckSignerPolicy(context.Background(), up1.Client(), policy, f.tenant, f.key, f.account, f.genesis,
		[]string{up1.URL, up2.URL, contra.URL}, 1500)
	if !errors.Is(err, ErrNotEnforcing) {
		t.Fatalf("a valid contradicting statement must refuse: %v", err)
	}
}

func TestANewerNoBeatsAnOlderYesWhateverTheCount(t *testing.T) {
	f := newFixture(t)
	policy, err := BuildSignerPolicy("any", [][32]byte{f.tenant})
	if err != nil {
		t.Fatal(err)
	}
	oldYes := f.statement(t, true, 1000, 2000)
	newNo := f.statement(t, false, 1200, 2000)
	up1, up2, up3 := serve(t, oldYes, http.StatusOK), serve(t, oldYes, http.StatusOK), serve(t, newNo, http.StatusOK)
	defer up1.Close()
	defer up2.Close()
	defer up3.Close()
	_, err = CheckSignerPolicy(context.Background(), up1.Client(), policy, f.tenant, f.key, f.account, f.genesis,
		[]string{up1.URL, up2.URL, up3.URL}, 1500)
	if !errors.Is(err, ErrNotEnforcing) {
		t.Fatalf("a newer no must beat two older yes: %v", err)
	}
}

func TestANewerYesBeatsAnOlderNo(t *testing.T) {
	f := newFixture(t)
	policy, err := BuildSignerPolicy("any", [][32]byte{f.tenant})
	if err != nil {
		t.Fatal(err)
	}
	oldNo := f.statement(t, false, 1000, 2000)
	newYes := f.statement(t, true, 1200, 2000)
	up1, up2, up3 := serve(t, newYes, http.StatusOK), serve(t, newYes, http.StatusOK), serve(t, oldNo, http.StatusOK)
	defer up1.Close()
	defer up2.Close()
	defer up3.Close()
	if _, err := CheckSignerPolicy(context.Background(), up1.Client(), policy, f.tenant, f.key, f.account, f.genesis,
		[]string{up1.URL, up2.URL, up3.URL}, 1500); err != nil {
		t.Fatalf("a newer yes with a majority must pass: %v", err)
	}
}
