package tenantsnapshot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/mailbox"
)

const orderVectorPath = "../../../sdk/vectors/snapshot-order-layout.json"

func fill(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

// vectorOrder is the fixed order the shared vector pins. The signature and
// the wrapper are stand-in bytes: the vector covers layout and domains, not
// randomised signing.
func vectorOrder() Order {
	return Order{
		ChainGenesis:    fill(0x11),
		ProviderID:      fill(0x22),
		LeaseID:         7,
		VolumeID:        fill(0x33),
		SnapshotID:      fill(0x44),
		Sequence:        3,
		Consistency:     ConsistencyCrash,
		ExpiresAtBlock:  500,
		DEKWrapper:      bytes.Repeat([]byte{0xaa}, 40),
		TenantPublicKey: bytes.Repeat([]byte{0xbb}, 52),
		Signature:       bytes.Repeat([]byte{0xcc}, 36),
	}
}

func TestOrderLayoutMatchesSharedVector(t *testing.T) {
	o := vectorOrder()
	envelope := bytes.Repeat([]byte{0xee}, 20)
	put := PutDigest(o.ChainGenesis, o.LeaseID, o.Sequence, envelope)
	if put != mailbox.SnapshotOrderPutDigest(o.ChainGenesis, o.LeaseID, o.Sequence, envelope) {
		t.Fatal("client PUT digest differs from the mailbox's")
	}
	got := map[string]string{
		"encoded_hex":        hex.EncodeToString(o.Encode()),
		"signed_message_hex": hex.EncodeToString(o.SignedMessage()),
		"dek_wrap_info_hex":  hex.EncodeToString(DEKWrapInfo(o.ChainGenesis, o.LeaseID, o.VolumeID, o.SnapshotID)),
		"mailbox_info_hex":   hex.EncodeToString(MailboxInfo(o.ChainGenesis, o.LeaseID, o.Sequence)),
		"put_digest_hex":     hex.EncodeToString(put[:]),
	}
	if os.Getenv("OPENINFRA_WRITE_SNAPSHOT_ORDER_VECTOR") == "1" {
		writeOrderVector(t, o, envelope, got)
	}
	raw, err := os.ReadFile(orderVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var vec map[string]string
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"encoded_hex", "signed_message_hex", "dek_wrap_info_hex", "mailbox_info_hex", "put_digest_hex"} {
		if vec[name] != got[name] {
			t.Errorf("%s: vector %s, computed %s", name, vec[name], got[name])
		}
	}
}

func writeOrderVector(t *testing.T, o Order, envelope []byte, got map[string]string) {
	t.Helper()
	doc := map[string]string{
		"description":       "ADR-057 Amendment 4 snapshot order layout: one fixed input, the bytes the Go client and the Rust reader must both produce. Numbers are decimal strings.",
		"genesis":           hex.EncodeToString(o.ChainGenesis[:]),
		"provider":          hex.EncodeToString(o.ProviderID[:]),
		"lease_id":          strconv.FormatUint(o.LeaseID, 10),
		"volume_id":         hex.EncodeToString(o.VolumeID[:]),
		"snapshot_id":       hex.EncodeToString(o.SnapshotID[:]),
		"sequence":          strconv.FormatUint(o.Sequence, 10),
		"consistency":       strconv.Itoa(int(o.Consistency)),
		"expires_at_block":  strconv.FormatUint(o.ExpiresAtBlock, 10),
		"dek_wrapper":       hex.EncodeToString(o.DEKWrapper),
		"tenant_public_key": hex.EncodeToString(o.TenantPublicKey),
		"signature":         hex.EncodeToString(o.Signature),
		"put_envelope":      hex.EncodeToString(envelope),
	}
	for k, v := range got {
		doc[k] = v
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Clean(orderVectorPath), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

type sealFixture struct {
	plan      OrderPlan
	facts     PinnedFacts
	tenant    *compositesig.PrivateKey
	recipient *hybridkem.PrivateKey
}

func newSealFixture(t *testing.T) sealFixture {
	t.Helper()
	pub, priv, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	return sealFixture{
		plan: OrderPlan{
			ChainGenesis:     fill(0x11),
			ProviderID:       fill(0x22),
			LeaseID:          7,
			VolumeID:         fill(0x33),
			SnapshotID:       fill(0x44),
			Sequence:         3,
			HasPrevious:      true,
			PreviousSequence: 2,
			Consistency:      ConsistencyCrash,
			ExpiresAtBlock:   1000 + 600,
			DEK:              fill(0x55),
			ProviderEncKey:   pub.Bytes(),
		},
		facts:     PinnedFacts{Head: 1000, LeaseActive: true, LeaseEnd: 9000, Provider: fill(0x22)},
		tenant:    tenant,
		recipient: priv,
	}
}

func TestSealedOrderOpensWithItsOwnInfoAndVerifies(t *testing.T) {
	f := newSealFixture(t)
	sealed, order, err := SealOrder(f.plan, f.facts, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := hybridkem.Open(f.recipient, MailboxInfo(f.plan.ChainGenesis, f.plan.LeaseID, f.plan.Sequence), sealed)
	if err != nil {
		t.Fatalf("mailbox envelope does not open with its own info: %v", err)
	}
	if !bytes.Equal(plain, order.Encode()) {
		t.Fatal("opened bytes differ from the encoded order")
	}
	if _, err := hybridkem.Open(f.recipient, MailboxInfo(f.plan.ChainGenesis, f.plan.LeaseID, f.plan.Sequence+1), sealed); err == nil {
		t.Fatal("envelope opened under another sequence's info")
	}
	dek, err := hybridkem.Open(f.recipient, DEKWrapInfo(f.plan.ChainGenesis, f.plan.LeaseID, f.plan.VolumeID, f.plan.SnapshotID), order.DEKWrapper)
	if err != nil || !bytes.Equal(dek, f.plan.DEK[:]) {
		t.Fatalf("DEK wrapper does not unwrap to the plan's DEK: %v", err)
	}
	if err := compositesig.Verify(order.TenantPublicKey, OrderContext, order.SignedMessage(), order.Signature); err != nil {
		t.Fatalf("order signature does not verify under ORDER_CONTEXT: %v", err)
	}
}

func TestSealOrderRefusesBeforeAnyBytes(t *testing.T) {
	base := newSealFixture(t)
	cases := []struct {
		name   string
		mutate func(*sealFixture)
		want   error
	}{
		{"lease not Active", func(f *sealFixture) { f.facts.LeaseActive = false }, ErrLeaseNotActive},
		{"lease ended at the pinned head", func(f *sealFixture) { f.facts.LeaseEnd = f.facts.Head }, ErrLeaseEnded},
		{"assigned to another provider", func(f *sealFixture) { f.facts.Provider = fill(0x99) }, ErrNotAssignedHere},
		{"expiry at the head", func(f *sealFixture) { f.plan.ExpiresAtBlock = f.facts.Head }, ErrExpiryNotFuture},
		{"expiry past the lifetime cap", func(f *sealFixture) { f.plan.ExpiresAtBlock = f.facts.Head + MaxOrderLifetimeBlocks + 1 }, ErrExpiryTooFar},
		{"quiesced mode", func(f *sealFixture) { f.plan.Consistency = 2 }, ErrConsistency},
		{"reusing a signed sequence", func(f *sealFixture) { f.plan.Sequence = f.plan.PreviousSequence }, ErrSequenceNotNext},
		{"skipping a sequence", func(f *sealFixture) { f.plan.Sequence = f.plan.PreviousSequence + 2 }, ErrSequenceNotNext},
	}
	for _, c := range cases {
		f := base
		c.mutate(&f)
		sealed, _, err := SealOrder(f.plan, f.facts, f.tenant)
		if err != c.want || sealed != nil {
			t.Errorf("%s: err = %v, sealed bytes = %d; want %v and none", c.name, err, len(sealed), c.want)
		}
	}
	at := base
	at.plan.ExpiresAtBlock = at.facts.Head + MaxOrderLifetimeBlocks
	if _, _, err := SealOrder(at.plan, at.facts, at.tenant); err != nil {
		t.Errorf("expiry at the cap should be signed: %v", err)
	}
}

func TestPutOrderSendsSignedBytesToTheMailbox(t *testing.T) {
	var seenPath string
	var seenSig []byte
	var seenBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenSig, _ = hex.DecodeString(r.Header.Get("X-OpenInfra-Consumer-Signature"))
		seenBody = make([]byte, r.ContentLength)
		_, _ = r.Body.Read(seenBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	var seed [32]byte
	seed[0] = 0x42
	consumer := ed25519.NewKeyFromSeed(seed[:])
	genesis := fill(0x11)
	sealed := []byte("sealed-bytes")
	if err := PutOrder(context.Background(), srv.Client(), srv.URL+"/", genesis, 7, 3, sealed, consumer); err != nil {
		t.Fatal(err)
	}
	if seenPath != "/snapshot-orders/7/3" || !bytes.Equal(seenBody, sealed) {
		t.Fatalf("path %q, body %q", seenPath, seenBody)
	}
	digest := PutDigest(genesis, 7, 3, sealed)
	if !ed25519.Verify(consumer.Public().(ed25519.PublicKey), digest[:], seenSig) {
		t.Fatal("consumer signature does not verify over the PUT digest")
	}
}
