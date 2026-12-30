package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/hybridkem"
)

// mailboxFixture is one tenant wallet (the consumer), one provider's sealing key and one signed declaration.
type mailboxFixture struct {
	genesis  [32]byte
	lease    uint64
	edSeed   []byte
	consumer ed25519.PrivateKey
	ck       *compositesig.PrivateKey
	provPub  *hybridkem.PublicKey
	provPriv *hybridkem.PrivateKey
}

func newMailboxFixture(t *testing.T) mailboxFixture {
	t.Helper()
	full := make([]byte, compositesig.SeedSize)
	for i := range full {
		full[i] = byte(i + 7)
	}
	ck, err := compositesig.NewPrivateKey(compositesig.Composite65, full)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var genesis [32]byte
	for i := range genesis {
		genesis[i] = 0xa5
	}
	return mailboxFixture{
		genesis: genesis, lease: 9, edSeed: full[:ed25519.SeedSize],
		consumer: ed25519.NewKeyFromSeed(full[:ed25519.SeedSize]), ck: ck,
		provPub: pub, provPriv: priv,
	}
}

func (f mailboxFixture) declare(t *testing.T, label string, revision, expiry uint64) gateway.IngressDeclaration {
	t.Helper()
	d, err := gateway.Sign(f.ck, gateway.IngressDeclaration{
		Label: label, Lease: f.lease, Port: 8080, Genesis: f.genesis,
		Gateway: [32]byte{0x67}, Revision: revision, Expiry: expiry,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (f mailboxFixture) build(t *testing.T, d gateway.IngressDeclaration, slot uint8, notAfter uint64) (frame, put []byte) {
	t.Helper()
	frame, put, err := buildIngressFrame(ingressBuild{
		Genesis: f.genesis, Lease: f.lease, Slot: slot, Revision: d.Revision, NotAfter: notAfter,
		Declaration: d, Provider: f.provPub, Consumer: f.consumer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return frame, put
}

// TestBuiltFrameIsAcceptedByTheMailboxRulesAndOpensForTheProvider checks the bytes exactly as the
// mailbox and the Agent check them, in the same order.
func TestBuiltFrameIsAcceptedByTheMailboxRulesAndOpensForTheProvider(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 1700000000000, 5000)
	const notAfter = 4_000_000_000
	frame, put := f.build(t, d, 2, notAfter)
	consumer := [32]byte(f.consumer.Public().(ed25519.PublicKey))

	if !envelopesig.IngressDeclaration.VerifyPut(f.genesis, f.lease, frame, consumer, put) {
		t.Fatal("the PUT signature does not verify against the consumer")
	}
	parsed, ok := envelopesig.VerifyIngressFrame(f.genesis, f.lease, consumer, frame)
	if !ok {
		t.Fatal("the frame signature does not verify against the consumer")
	}
	if parsed.Slot != 2 || parsed.Revision != d.Revision || parsed.NotAfter != notAfter {
		t.Fatalf("the frame header is %+v", parsed)
	}
	plain, err := hybridkem.Open(f.provPriv, envelopesig.IngressSealInfo(f.genesis, f.lease, 2), parsed.Sealed)
	if err != nil {
		t.Fatalf("the provider cannot open the sealed declaration: %v", err)
	}
	got, err := gateway.DecodeDeclarationPayload(plain)
	if err != nil {
		t.Fatalf("the payload is not in its one encoding: %v", err)
	}
	if err := gateway.VerifyDeclaration(got); err != nil {
		t.Fatalf("the declaration the provider opens does not verify: %v", err)
	}
	if got.Label != "shop" || got.Lease != f.lease || got.Port != 8080 || got.Revision != d.Revision || got.Expiry != 5000 {
		t.Fatalf("the declaration changed on the way: %+v", got)
	}
}

// TestTheFrameNamesItsSlotInsideTheSignature: the slot byte is signed, so the mailbox can
// refuse a frame PUT to another route.
func TestTheFrameNamesItsSlotInsideTheSignature(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 10, 5000)
	frame, _ := f.build(t, d, 1, 4_000_000_000)
	consumer := [32]byte(f.consumer.Public().(ed25519.PublicKey))
	parsed, ok := envelopesig.VerifyIngressFrame(f.genesis, f.lease, consumer, frame)
	if !ok || parsed.Slot != 1 {
		t.Fatalf("the slot is not signed inside the frame: %+v %v", parsed, ok)
	}
	// Changing the slot byte breaks the frame signature, so it cannot move to another route.
	moved := append([]byte(nil), frame...)
	moved[1+64] = 2
	if _, ok := envelopesig.VerifyIngressFrame(f.genesis, f.lease, consumer, moved); ok {
		t.Fatal("a frame moved to another slot still verifies")
	}
}

func TestBuildRefusesAMismatchedRevisionOrAnotherAccount(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 10, 5000)
	_, _, err := buildIngressFrame(ingressBuild{
		Genesis: f.genesis, Lease: f.lease, Slot: 0, Revision: 11, NotAfter: 4_000_000_000,
		Declaration: d, Provider: f.provPub, Consumer: f.consumer,
	})
	if err == nil {
		t.Fatal("a frame whose revision differs from its declaration was built")
	}
	other := newMailboxFixture(t)
	other.consumer = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	_, _, err = buildIngressFrame(ingressBuild{
		Genesis: f.genesis, Lease: f.lease, Slot: 0, Revision: 10, NotAfter: 4_000_000_000,
		Declaration: d, Provider: f.provPub, Consumer: other.consumer,
	})
	if err == nil || !strings.Contains(err.Error(), "not signed by the lease's consumer") {
		t.Fatalf("a declaration signed by another account was built: %v", err)
	}
}

func TestWithdrawalIsALaterRevisionThatEndsAtTheHead(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 10, 5000)
	w, err := gateway.Sign(f.ck, withdrawalOf(d, 12, 4000))
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.VerifyDeclaration(w); err != nil {
		t.Fatalf("the withdrawal does not verify: %v", err)
	}
	if w.Revision != 12 || w.Expiry != 4000 || w.Label != "shop" || w.Port != 8080 {
		t.Fatalf("the withdrawal is %+v", w)
	}
}

func TestRevisionGoesUpEvenWithTheStateLost(t *testing.T) {
	now := uint64(1_800_000_000_000)
	cases := []struct {
		name        string
		floor, want uint64
	}{
		{"nothing held: the clock", 0, now},
		{"the highest held revision is below the clock", now - 7, now},
		{"the highest held revision is above the clock", now + 50, now + 51},
	}
	for _, c := range cases {
		got, err := ingressRevision(now, c.floor)
		if err != nil || got != c.want {
			t.Errorf("%s: got %d, %v; want %d", c.name, got, err, c.want)
		}
	}
	earlier, _ := ingressRevision(now, 0)
	later, _ := ingressRevision(now+1, earlier)
	if later <= earlier {
		t.Fatalf("a later revision (%d) is not above the earlier one (%d)", later, earlier)
	}
}

// TestAFloorFarAheadOfTheClockStopsThePublish: a revision near the top of the range is never
// chosen automatically, so one bad record cannot lock a slot and gateway for good.
func TestAFloorFarAheadOfTheClockStopsThePublish(t *testing.T) {
	now := uint64(1_800_000_000_000)
	if _, err := ingressRevision(now, ^uint64(0)-5); err == nil {
		t.Fatal("a revision near the top of the u64 range was chosen")
	}
	if _, err := ingressRevision(now, now+ingressRevisionSlackMillis+1); err == nil {
		t.Fatal("a floor beyond the slack was accepted")
	}
}

// TestAFrameThatDoesNotVerifyIsNotCounted: the mailbox's frame is checked against the wallet
// before its revision is used.
func TestAFrameThatDoesNotVerifyIsNotCounted(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 40, 5000)
	frame, _ := f.build(t, d, 0, 4_000_000_000)
	consumer := [32]byte(f.consumer.Public().(ed25519.PublicKey))
	ok := ingressSlotView{Slot: 0, Held: true, Revision: 40, Frame: frame}
	if err := verifyIngressView(ok, f.genesis, f.lease, consumer); err != nil {
		t.Fatalf("a frame of this wallet does not verify: %v", err)
	}
	forged := append([]byte(nil), frame...)
	forged[len(forged)-1] ^= 0xff
	bad := ingressSlotView{Slot: 0, Held: true, Revision: 40, Frame: forged}
	if err := verifyIngressView(bad, f.genesis, f.lease, consumer); err == nil {
		t.Fatal("a changed frame was counted")
	}
}

// TestALostMailboxDoesNotFreeALiveSlot: a slot the mailbox shows empty is still taken while this
// tool's record for it is live.
func TestALostMailboxDoesNotFreeALiveSlot(t *testing.T) {
	gw := [32]byte{0x67}
	now := uint64(1_000)
	state := ingressState{Slots: map[string]ingressSlotRecord{
		"0": {Gateway: hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32)), Revision: 9, NotAfter: now + 100},
		"1": {Gateway: hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32)), Revision: 9, NotAfter: now - 1},
	}}
	views := make([]ingressSlotView, ingressSlotCount)
	got, err := chooseIngressSlot(ingressSend{slot: -1, gateway: gw}, state, views, now)
	if err != nil || got != 1 {
		t.Fatalf("a live record was freed, or an ended one was not: got %d, %v", got, err)
	}
	if occupiedIngressSlot(0, state, views, now) != true {
		t.Fatal("a live record with an empty mailbox slot was counted as free")
	}
}

// TestTheLoopbackRuleReadsTheHost: a loopback-looking name with another host is refused.
func TestTheLoopbackRuleReadsTheHost(t *testing.T) {
	for _, bad := range []string{"http://127.0.0.1.example.com:8080", "http://203.0.113.9", "ftp://127.0.0.1"} {
		if checkHTTPSOrLoopback(bad) == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	for _, good := range []string{"https://mb.example", "http://127.0.0.1:8080", "http://localhost:9"} {
		if err := checkHTTPSOrLoopback(good); err != nil {
			t.Errorf("%s was refused: %v", good, err)
		}
	}
}

func TestSlotChoiceKeepsAGatewaysSlotAndFillsTheFreeOne(t *testing.T) {
	gw := [32]byte{0x67}
	gwHex := hex.EncodeToString(gw[:])
	other := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	empty := func() []ingressSlotView {
		v := make([]ingressSlotView, ingressSlotCount)
		for i := range v {
			v[i].Slot = i
		}
		return v
	}
	state := ingressState{Slots: map[string]ingressSlotRecord{
		"2": {Gateway: gwHex, Revision: 5},
		"0": {Gateway: other, Revision: 3},
	}}
	views := empty()
	views[0].Held = true
	s := ingressSend{slot: -1, gateway: gw}
	if got, err := chooseIngressSlot(s, state, views, 0); err != nil || got != 2 {
		t.Fatalf("the gateway's own slot: got %d, %v", got, err)
	}
	s.gateway = [32]byte{0x99}
	if got, err := chooseIngressSlot(s, state, views, 0); err != nil || got != 1 {
		t.Fatalf("a new gateway takes the first free slot: got %d, %v", got, err)
	}
	full := empty()
	for i := range full {
		full[i].Held = true
	}
	if _, err := chooseIngressSlot(s, state, full, 0); err == nil || !strings.Contains(err.Error(), "withdraw one") {
		t.Fatalf("a full lease did not say how to free a slot: %v", err)
	}
	if got, err := chooseIngressSlot(ingressSend{slot: 3}, state, full, 0); err != nil || got != 3 {
		t.Fatalf("an explicit slot is taken: got %d, %v", got, err)
	}
	if _, err := chooseIngressSlot(ingressSend{slot: 4}, state, full, 0); err == nil {
		t.Fatal("slot 4 was accepted")
	}
}

func TestEveryNamedRefusalIsExplainedInPlainWords(t *testing.T) {
	cases := []struct {
		status int
		reply  string
		want   string
	}{
		{http.StatusConflict, "mailbox: a declaration replaces its slot only with a later revision (section 3a)", "must go up"},
		{http.StatusConflict, "mailbox: lease is terminal (Completed or Expired)", "has ended"},
		{http.StatusBadRequest, "mailbox: a declaration's not_after may not be earlier than the slot's earlier frames", "--valid-for"},
		{http.StatusBadRequest, "mailbox: the declaration's not_after is beyond the maximum lifetime (one day)", "24 hours"},
		{http.StatusBadRequest, "mailbox: the declaration's not_after has already passed", "clock"},
		{http.StatusForbidden, "mailbox: only the lease's consumer may write its declarations", "wallet"},
		{http.StatusForbidden, "mailbox: the declaration's signature does not verify against the lease's consumer", "--wallet"},
		{http.StatusNotFound, "mailbox: lease does not exist in finalized state", "finalized"},
		{http.StatusTooManyRequests, "mailbox: this consumer already holds its maximum number of declaration leases", "maximum"},
		{http.StatusServiceUnavailable, "mailbox: the chain validation read failed", "try again"},
		{http.StatusTeapot, "odd", "HTTP 418"},
	}
	for _, c := range cases {
		got := explainIngressRefusal(c.status, c.reply)
		if !strings.Contains(got, c.want) {
			t.Errorf("HTTP %d %q: %q does not contain %q", c.status, c.reply, got, c.want)
		}
	}
}

func TestPutReachesTheSlotRouteWithTheSignatureHeader(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 20, 5000)
	frame, put := f.build(t, d, 3, 4_000_000_000)
	var gotPath, gotMethod, gotHeader string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotHeader = r.Method, r.URL.Path, r.Header.Get(envelopesig.SignatureHeader)
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte("mailbox: a declaration replaces its slot only with a later revision (section 3a)\n"))
	}))
	defer srv.Close()
	status, reply, err := putIngressSlot(context.Background(), srv.Client(), srv.URL, f.lease, 3, frame, put)
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPut || gotPath != "/envelopes/9/ingress/3" {
		t.Fatalf("the PUT went to %s %s", gotMethod, gotPath)
	}
	if gotHeader != hex.EncodeToString(put) {
		t.Fatal("the signature header is not the PUT signature")
	}
	if !bytes.Equal(gotBody, frame) {
		t.Fatal("the body is not the frame")
	}
	if status != http.StatusConflict || !strings.Contains(explainIngressRefusal(status, reply), "must go up") {
		t.Fatalf("the refusal was not explained: %d %q", status, reply)
	}
}

func TestSlotReadsDistinguishEmptyHeldAndEnded(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 30, 5000)
	frame, _ := f.build(t, d, 0, 4_000_000_000)
	mode := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case 0:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(ingressEmptyReply + "\n"))
		case 1:
			_, _ = w.Write(frame)
		default:
			w.WriteHeader(http.StatusGone)
		}
	}))
	defer srv.Close()
	client := srv.Client()
	v, err := getIngressSlot(context.Background(), client, srv.URL, f.lease, 0)
	if err != nil || v.Held {
		t.Fatalf("an empty slot: %+v, %v", v, err)
	}
	mode = 1
	v, err = getIngressSlot(context.Background(), client, srv.URL, f.lease, 0)
	if err != nil || !v.Held || v.Revision != 30 || v.NotAfter != 4_000_000_000 {
		t.Fatalf("a held slot: %+v, %v", v, err)
	}
	mode = 2
	if _, err := getIngressSlot(context.Background(), client, srv.URL, f.lease, 0); err == nil || !strings.Contains(err.Error(), "ended") {
		t.Fatalf("an ended lease: %v", err)
	}
}

func TestTheStateFileRemembersSlotsAndRefusesAnotherLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := loadIngressState(path, 9)
	if err != nil {
		t.Fatal(err)
	}
	st.Slots["1"] = ingressSlotRecord{Gateway: "aa", Revision: 4}
	if err := saveIngressState(path, st); err != nil {
		t.Fatal(err)
	}
	back, err := loadIngressState(path, 9)
	if err != nil || back.Slots["1"].Revision != 4 {
		t.Fatalf("the state did not come back: %+v, %v", back, err)
	}
	if _, err := loadIngressState(path, 10); err == nil {
		t.Fatal("a state for lease 9 was read as lease 10")
	}
}

func TestTheMailboxRouteIsRefusedUnlessItIsHTTPSOrLoopback(t *testing.T) {
	if _, err := ingressSlotURL("http://mailbox.example", 1, 0); err == nil {
		t.Fatal("a plain http mailbox was accepted")
	}
	got, err := ingressSlotURL("https://mb.example/", 9, 2)
	if err != nil || got != "https://mb.example/envelopes/9/ingress/2" {
		t.Fatalf("the slot route is %q, %v", got, err)
	}
}

// vectorPath is the cross-language vector the Agent's reader opens (agent-chain testdata).
const tenantVectorPath = "../../../provider-agent/crates/agent-chain/testdata/ingress-tenant-go.json"

type tenantVector struct {
	AgentPrivate string `json:"agent_private"`
	Consumer     string `json:"consumer"`
	Genesis      string `json:"genesis"`
	Lease        uint64 `json:"lease"`
	Slot         uint8  `json:"slot"`
	Revision     uint64 `json:"revision"`
	NotAfter     uint64 `json:"not_after"`
	Frame        string `json:"frame"`
}

// TestWriteTenantVector regenerates the cross-language vector when
// OPENINFRA_WRITE_INGRESS_TENANT_VECTOR=1 is set. The sealing is randomised, so the bytes change
// each time; the committed file is checked by TestTenantVectorIsCommitted.
func TestWriteTenantVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_INGRESS_TENANT_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_INGRESS_TENANT_VECTOR=1 to regenerate")
	}
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 1_700_000_000_000, 5000)
	frame, _ := f.build(t, d, 0, 4_000_000_000)
	v := tenantVector{
		AgentPrivate: hex.EncodeToString(f.provPriv.Bytes()),
		Consumer:     hex.EncodeToString(f.consumer.Public().(ed25519.PublicKey)),
		Genesis:      hex.EncodeToString(f.genesis[:]),
		Lease:        f.lease, Slot: 0, Revision: d.Revision, NotAfter: 4_000_000_000,
		Frame: hex.EncodeToString(frame),
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tenantVectorPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestTenantVectorIsCommitted checks the committed vector with the Go side: the frame verifies
// for its consumer, and the Agent's private key opens the declaration it carries.
func TestTenantVectorIsCommitted(t *testing.T) {
	raw, err := os.ReadFile(tenantVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v tenantVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	dec := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var genesis, consumer [32]byte
	copy(genesis[:], dec(v.Genesis))
	copy(consumer[:], dec(v.Consumer))
	frame := dec(v.Frame)
	if _, ok := envelopesig.VerifyIngressFrame(genesis, v.Lease, consumer, frame); !ok {
		t.Fatal("the committed frame does not verify")
	}
	priv, err := hybridkem.NewPrivateKey(dec(v.AgentPrivate))
	if err != nil {
		t.Fatal(err)
	}
	_, _, parsed, _ := envelopesig.ParseIngressFrame(frame)
	plain, err := hybridkem.Open(priv, envelopesig.IngressSealInfo(genesis, v.Lease, v.Slot), parsed.Sealed)
	if err != nil {
		t.Fatalf("the committed declaration does not open: %v", err)
	}
	d, err := gateway.DecodeDeclarationPayload(plain)
	if err != nil || gateway.VerifyDeclaration(d) != nil || d.Revision != v.Revision {
		t.Fatalf("the committed declaration is not valid: %v", err)
	}
}

// TestWithdrawFindsTheGatewaysSlotAndNeedsOne: a withdrawal names a slot or a gateway this tool
// declared, and a withdrawn record is not withdrawn twice.
func TestWithdrawFindsTheGatewaysSlotAndNeedsOne(t *testing.T) {
	gw := [32]byte{0x67}
	state := ingressState{Slots: map[string]ingressSlotRecord{
		"1": {Gateway: hex.EncodeToString(gw[:]), Revision: 4},
		"3": {Gateway: hex.EncodeToString(gw[:]), Revision: 5, Withdrawn: true},
	}}
	views := make([]ingressSlotView, ingressSlotCount)
	if got, err := chooseIngressSlot(ingressSend{withdraw: true, slot: -1, gateway: gw}, state, views, 0); err != nil || got != 1 {
		t.Fatalf("withdraw by gateway: got %d, %v", got, err)
	}
	if _, err := chooseIngressSlot(ingressSend{withdraw: true, slot: -1}, state, views, 0); err == nil {
		t.Fatal("a withdrawal with neither a slot nor a gateway was accepted")
	}
	other := [32]byte{0x99}
	if _, err := chooseIngressSlot(ingressSend{withdraw: true, slot: -1, gateway: other}, state, views, 0); err == nil {
		t.Fatal("a withdrawal for a gateway with no declaration was accepted")
	}
}

// TestDeclareAndWithdrawAreTheMailboxCommands: the tenant's commands route to the slots, and
// the gateway intake keeps its own names until the gateway stops reading it.
func TestDeclareAndWithdrawAreTheMailboxCommands(t *testing.T) {
	if err := runIngress([]string{"declare"}); err == nil || !strings.Contains(err.Error(), "--wallet") {
		t.Fatalf("declare did not route to the mailbox publish: %v", err)
	}
	if err := runIngress([]string{"withdraw"}); err == nil || !strings.Contains(err.Error(), "--slot") {
		t.Fatalf("withdraw did not route to the mailbox unpublish: %v", err)
	}
	if err := runIngress([]string{"show"}); err == nil || !strings.Contains(err.Error(), "--mailbox") {
		t.Fatalf("show without --file did not route to the slots: %v", err)
	}
}

// TP6: a withdrawal whose PUT did not finish is pending. The slot stays occupied until it is
// settled, and it can be withdrawn again; a settled withdrawal frees the slot.
func TestAPendingWithdrawalKeepsTheSlotOccupied(t *testing.T) {
	now := uint64(1798000000)
	empty := make([]ingressSlotView, ingressSlotCount)
	pending := ingressState{Slots: map[string]ingressSlotRecord{
		"0": {Gateway: "aa", Revision: 5, NotAfter: now + 60, Withdrawn: true, Pending: true},
	}}
	if !occupiedIngressSlot(0, pending, empty, now) {
		t.Fatal("a pending withdrawal freed its slot before it was settled")
	}
	settled := ingressState{Slots: map[string]ingressSlotRecord{
		"0": {Gateway: "aa", Revision: 5, NotAfter: now + 60, Withdrawn: true},
	}}
	if occupiedIngressSlot(0, settled, empty, now) {
		t.Fatal("a settled withdrawal still holds its slot")
	}
}

// TP7 (occupancy side): a pending record of any kind is never handed to another gateway.
func TestAPendingSlotIsNotChosenForAnotherGateway(t *testing.T) {
	now := uint64(1798000000)
	empty := make([]ingressSlotView, ingressSlotCount)
	state := ingressState{Slots: map[string]ingressSlotRecord{
		"0": {Gateway: "aa", Revision: 5, NotAfter: now - 1, Pending: true},
	}}
	n, err := chooseIngressSlot(ingressSend{slot: -1}, state, empty, now)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("a pending slot was chosen for a new declaration")
	}
}

// The declare and withdraw commands send the declaration the slot carries to the gateway's
// intake. An accepted answer is success; any other answer is reported with the mailbox kept.
func TestTheIntakeGetsTheDeclarationAndItsAnswerIsReported(t *testing.T) {
	var got []byte
	code := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/ingress" {
			t.Errorf("intake got %s %s", r.Method, r.URL.Path)
		}
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(code)
	}))
	defer srv.Close()

	d := gateway.IngressDeclaration{Label: "shop", Lease: 7, Port: 443, Revision: 9, Expiry: 1000}
	if err := sendToIntake(srv.URL, d); err != nil {
		t.Fatalf("accepted intake reported as failure: %v", err)
	}
	want, _ := encodeIngressFile(d)
	if !bytes.Equal(got, want) {
		t.Fatalf("intake got a different body than the declaration")
	}

	code = http.StatusServiceUnavailable
	err := sendToIntake(srv.URL, d)
	if err == nil || !strings.Contains(err.Error(), "run the same command again") {
		t.Fatalf("refused intake error %v does not say how to recover", err)
	}
}

// TP8: a withdrawal the mailbox took (settled) is still found by the gateway, so running the
// withdraw again sends the stored withdrawal to the intake instead of answering nothing to withdraw.
func TestAWithdrawalByGatewayFindsASettledOne(t *testing.T) {
	now := uint64(1798000000)
	empty := make([]ingressSlotView, ingressSlotCount)
	gw := [32]byte{0x0a}
	gwHex := hex.EncodeToString(gw[:])
	state := ingressState{Slots: map[string]ingressSlotRecord{
		"2": {Gateway: gwHex, Revision: 9, NotAfter: now + 60, Withdrawn: true},
	}}
	n, err := chooseIngressSlot(ingressSend{slot: -1, withdraw: true, gateway: gw}, state, empty, now)
	if err != nil {
		t.Fatalf("a settled withdrawal for the gateway was not found: %v", err)
	}
	if n != 2 {
		t.Fatalf("chose slot %d, want 2", n)
	}
}

// After a key change, a slot held under another key is not refused, and its revision is not counted: the replaced key
// may have written the highest one. With no key change, such a frame is an error.
func TestAHeldSlotUnderAReplacedKeyIsNotARefusal(t *testing.T) {
	view := ingressSlotView{Slot: 0, Held: true, Revision: 1<<64 - 1, Frame: []byte{1, 2, 3}}
	err := verifyIngressView(view, [32]byte{}, 9, [32]byte{})
	if !errors.Is(err, errHeldUnderOtherKey) {
		t.Fatalf("a held frame this wallet cannot verify: got %v, want errHeldUnderOtherKey", err)
	}
	if ignoreReplacedKeyFrame(&view, err, false) == nil || view.Revision == 0 {
		t.Fatal("a frame that does not verify was taken with no key change")
	}
	if err := ignoreReplacedKeyFrame(&view, err, true); err != nil || view.Revision != 0 || !view.Held {
		t.Fatalf("after a key change: %v, revision %d, held %v", err, view.Revision, view.Held)
	}
	if ignoreReplacedKeyFrame(&view, errors.New("the frame is signed for another slot"), true) == nil {
		t.Fatal("another fault was hidden by the key change")
	}
	if err := verifyIngressView(ingressSlotView{Slot: 0, Held: false}, [32]byte{}, 9, [32]byte{}); err != nil {
		t.Fatalf("an empty slot: %v", err)
	}
}
