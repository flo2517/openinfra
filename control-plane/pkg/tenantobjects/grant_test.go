package tenantobjects

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/compositesig"
)

func testGrantKey(t *testing.T) *GrantKey {
	t.Helper()
	storage := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	key, err := NewGrantKey(storage, bytes.Repeat([]byte{0x22}, compositesig.MLDSASeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func decodeBody(t *testing.T, grant *storagev1.ReadGrant) *storagev1.ReadGrantBody {
	t.Helper()
	body := &storagev1.ReadGrantBody{}
	if err := proto.Unmarshal(grant.Body, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestDelegateSignsExactlyTheNamedObjects(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	for _, name := range []string{"layer-a", "layer-b", "private"} {
		// As image layers are stored.
		if _, err := f.store.PutShared(ctx, name, bytes.NewReader(pattern(LeafSize+len(name))), f.addresses(), false); err != nil {
			t.Fatal(err)
		}
	}
	key := testGrantKey(t)
	terms := GrantTerms{Reader: [32]byte{7}, Lease: 42, Genesis: [32]byte{9}, NotAfter: time.Now().Add(time.Hour)}
	grant, objects, err := f.store.Delegate([]string{"layer-b", "layer-a"}, key, terms)
	if err != nil {
		t.Fatal(err)
	}
	if err := compositesig.Verify(grant.PublicKey, GrantContext, grant.Body, grant.Signature); err != nil {
		t.Fatalf("signature: %v", err)
	}
	body := decodeBody(t, grant)
	if !bytes.Equal(body.TenantKey, grant.PublicKey[:32]) || body.ReaderKey[0] != 7 || body.LeaseId != 42 ||
		body.GenesisHash[0] != 9 || body.NotAfterUnix != uint64(terms.NotAfter.Unix()) {
		t.Fatalf("body %v", body)
	}
	if len(body.Blobs) != 2 || len(objects) != 2 || objects[0].Name != "layer-b" || objects[1].Name != "layer-a" {
		t.Fatalf("granted %v, objects %d", body.Blobs, len(objects))
	}
	for i, object := range objects {
		copies := object.Copies
		if blob, shared, ok := object.Shared(); !ok || blob != copies[0].BlobID || shared != copies[0].Key {
			t.Fatalf("%s: one ciphertext was not given as one", object.Name)
		}
		if !bytes.Equal(body.Blobs[i].BlobId, copies[0].BlobID[:]) || body.Blobs[i].SizeBytes != object.BlobSize {
			t.Fatalf("blob %d differs from its object", i)
		}
		stored, err := f.store.Stat(object.Name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(stored.BlobID, copies[0].BlobID[:]) || len(copies) != len(stored.Holders) {
			t.Fatalf("%s: not the index's object", object.Name)
		}
		// What is handed to the reader opens what a holder stores.
		var plain bytes.Buffer
		e, err := f.store.entry(object.Name)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.download(ctx, copies[0].Holder, e, copies[0].BlobID, copies[0].Key, &plain); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(plain.Bytes(), pattern(int(object.Size))) {
			t.Fatalf("%s: the delegated key does not open it", object.Name)
		}
	}
}

func TestDelegateRefuses(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	if _, err := f.store.Put(ctx, "one", bytes.NewReader(pattern(10)), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	key := testGrantKey(t)
	good := GrantTerms{NotAfter: time.Now().Add(time.Hour)}
	expired, tooLong := good, good
	expired.NotAfter = time.Now().Add(-time.Second)
	tooLong.NotAfter = time.Now().Add(MaxGrantLifetime + time.Hour)
	for name, c := range map[string]struct {
		names []string
		terms GrantTerms
	}{
		"no name":             {nil, good},
		"too many names":      {make([]string, MaxGrantBlobs+1), good},
		"unknown name":        {[]string{"one", "two"}, good},
		"a name twice":        {[]string{"one", "one"}, good},
		"already expired":     {[]string{"one"}, expired},
		"too long a lifetime": {[]string{"one"}, tooLong},
	} {
		if grant, objects, err := f.store.Delegate(c.names, key, c.terms); err == nil || grant != nil || objects != nil {
			t.Errorf("%s: a grant was made", name)
		}
	}
	f.forge(t, func(i *index) {
		e := i.Objects["one"]
		e.BlobID = bytes.Repeat([]byte{1}, 32)
		i.Objects["one"] = e
	})
	if _, _, err := f.store.Delegate([]string{"one"}, key, good); err == nil {
		t.Error("a grant was made from an index the root did not write")
	}
}

// The shared vectors: this package makes them, and the storage node
// (provider-agent/crates/agent-storage/tests/grant_vectors.rs) gives each case
// the verdict it names. Regenerate with OPENINFRA_REGENERATE_GRANT_VECTORS=1.
const grantVectorsPath = "../../../sdk/vectors/storage-read-grant.json"

type grantVectors struct {
	Description string            `json:"description"`
	Context     string            `json:"context"`
	Seed        string            `json:"composite_seed"`
	PublicKey   string            `json:"public_key"`
	GrantKeyID  string            `json:"grant_key_id"`
	TenantKey   string            `json:"tenant_key"`
	ReaderKey   string            `json:"reader_key"`
	Genesis     string            `json:"genesis_hash"`
	Lease       uint64            `json:"lease_id"`
	NotAfter    uint64            `json:"not_after_unix"`
	Blobs       []grantVectorBlob `json:"blobs"`
	Body        string            `json:"body"`
	Grant       string            `json:"grant"`
	Cases       []grantVectorCase `json:"cases"`
}

type grantVectorBlob struct {
	ID   string `json:"blob_id"`
	Size uint64 `json:"size_bytes"`
}

// grantVectorCase is one presentation of a grant to a node.
type grantVectorCase struct {
	Name string `json:"name"`
	// Grant is an encoded ReadGrant; absent for the one above, unchanged.
	Grant string `json:"grant,omitempty"`
	// Reader is the key of the TLS connection, Blob the blob asked for, Now
	// the node's clock and ListedID the tenant's configured grant_key_id,
	// empty when it has none.
	Reader   string `json:"reader_key"`
	Blob     string `json:"blob_id"`
	Now      uint64 `json:"now_unix"`
	ListedID string `json:"listed_grant_key_id"`
	Expect   string `json:"expect"`
}

func makeGrantVectors(t *testing.T) grantVectors {
	t.Helper()
	key := testGrantKey(t)
	terms := GrantTerms{Lease: 42, NotAfter: time.Unix(1_900_000_000, 0)}
	copy(terms.Reader[:], bytes.Repeat([]byte{0x33}, 32))
	copy(terms.Genesis[:], bytes.Repeat([]byte{0x44}, 32))
	blobs := []*storagev1.GrantedBlob{
		{BlobId: bytes.Repeat([]byte{0x55}, 32), SizeBytes: 1_048_576},
		{BlobId: bytes.Repeat([]byte{0x66}, 32), SizeBytes: 3_145_728},
	}
	sign := func() *storagev1.ReadGrant {
		grant, err := signGrant(key, terms, blobs)
		if err != nil {
			t.Fatal(err)
		}
		return grant
	}
	encode := func(grant *storagev1.ReadGrant) string {
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(data)
	}
	grant := sign()
	public := grant.PublicKey
	v := grantVectors{
		Description: "Read grants of ADR-068 Amendment 1. Test keys only; never use this seed.",
		Context:     GrantContext,
		Seed:        hex.EncodeToString(append(bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)...)),
		PublicKey:   hex.EncodeToString(public),
		GrantKeyID:  key.ID(),
		TenantKey:   hex.EncodeToString(public[:32]),
		ReaderKey:   hex.EncodeToString(terms.Reader[:]),
		Genesis:     hex.EncodeToString(terms.Genesis[:]),
		Lease:       terms.Lease,
		NotAfter:    uint64(terms.NotAfter.Unix()),
		Body:        hex.EncodeToString(grant.Body),
		Grant:       encode(grant),
	}
	for _, blob := range blobs {
		v.Blobs = append(v.Blobs, grantVectorBlob{ID: hex.EncodeToString(blob.BlobId), Size: blob.SizeBytes})
	}
	valid := grantVectorCase{
		Reader: v.ReaderKey, Blob: v.Blobs[1].ID,
		Now: v.NotAfter - 3600, ListedID: v.GrantKeyID, Expect: "ok",
	}
	add := func(name, expect string, change func(*grantVectorCase)) {
		c := valid
		c.Name, c.Expect = name, expect
		change(&c)
		v.Cases = append(v.Cases, c)
	}
	altered := func(change func(*storagev1.ReadGrant)) func(*grantVectorCase) {
		return func(c *grantVectorCase) {
			copied, ok := proto.Clone(grant).(*storagev1.ReadGrant)
			if !ok {
				t.Fatal("clone")
			}
			change(copied)
			c.Grant = encode(copied)
		}
	}
	add("valid", "ok", func(*grantVectorCase) {})
	add("last second", "ok", func(c *grantVectorCase) { c.Now = v.NotAfter - 1 })
	add("expired", "expired", func(c *grantVectorCase) { c.Now = v.NotAfter })
	add("expiry more than 31 days ahead", "too_long", func(c *grantVectorCase) { c.Now = v.NotAfter - 31*24*3600 - 1 })
	add("another reader's key", "other_reader", func(c *grantVectorCase) { c.Reader = hex.EncodeToString(bytes.Repeat([]byte{0x34}, 32)) })
	add("a blob outside the grant", "not_granted", func(c *grantVectorCase) { c.Blob = hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32)) })
	add("tenant without grant_key_id", "unknown_key", func(c *grantVectorCase) { c.ListedID = "" })
	add("another grant_key_id listed", "unknown_key", func(c *grantVectorCase) { c.ListedID = hex.EncodeToString(bytes.Repeat([]byte{0x88}, 32)) })
	add("body changed after signing", "bad_signature", altered(func(g *storagev1.ReadGrant) {
		body := decodeBody(t, g)
		body.NotAfterUnix += 60
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		g.Body = encoded
	}))
	// Ed25519 comes first in a composite signature.
	add("wrong Ed25519 half", "bad_signature", altered(func(g *storagev1.ReadGrant) { g.Signature[0] ^= 1 }))
	add("wrong ML-DSA half", "bad_signature", altered(func(g *storagev1.ReadGrant) { g.Signature[ed25519.SignatureSize] ^= 1 }))
	add("classical signature alone", "malformed", altered(func(g *storagev1.ReadGrant) { g.Signature = g.Signature[:ed25519.SignatureSize] }))
	// Another surface's signature of the same bytes is not a grant.
	add("signed under another context", "bad_signature", altered(func(g *storagev1.ReadGrant) {
		signature, err := key.key.Sign("openinfra/other/v1", g.Body)
		if err != nil {
			t.Fatal(err)
		}
		g.Signature = signature
	}))
	// A grant for a node that does not check the lease is no grant here.
	add("signed under the first version's context", "bad_signature", altered(func(g *storagev1.ReadGrant) {
		signature, err := key.key.Sign("openinfra/storage-read-grant/v1", g.Body)
		if err != nil {
			t.Fatal(err)
		}
		g.Signature = signature
	}))
	return v
}

func TestGrantVectors(t *testing.T) {
	if os.Getenv("OPENINFRA_REGENERATE_GRANT_VECTORS") == "1" {
		data, err := json.MarshalIndent(makeGrantVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(grantVectorsPath, append(data, '\n'), 0o644); err != nil { //nolint:gosec // public test data
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(grantVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var committed grantVectors
	if err := json.Unmarshal(data, &committed); err != nil {
		t.Fatal(err)
	}
	// ML-DSA signing is randomized, so signatures differ from run to run; all
	// else must be what this code makes today.
	fresh := makeGrantVectors(t)
	if committed.Body != fresh.Body || committed.PublicKey != fresh.PublicKey || committed.GrantKeyID != fresh.GrantKeyID {
		t.Fatal("the committed vectors are not what Delegate signs")
	}
	if len(committed.Cases) != len(fresh.Cases) {
		t.Fatalf("%d cases committed, %d made", len(committed.Cases), len(fresh.Cases))
	}
	for i, c := range committed.Cases {
		want := fresh.Cases[i]
		if (c.Grant == "") != (want.Grant == "") {
			t.Errorf("case %d: one of the two changes the grant", i)
		}
		c.Grant, want.Grant = "", ""
		if c != want {
			t.Errorf("case %d: committed %+v, made %+v", i, c, want)
		}
	}
	// Every case's signature is good or bad as it says.
	for _, c := range committed.Cases {
		if c.Grant == "" {
			c.Grant = committed.Grant
		}
		encoded, err := hex.DecodeString(c.Grant)
		if err != nil {
			t.Fatal(err)
		}
		grant := &storagev1.ReadGrant{}
		if err := proto.Unmarshal(encoded, grant); err != nil {
			t.Fatal(err)
		}
		err = compositesig.Verify(grant.PublicKey, GrantContext, grant.Body, grant.Signature)
		bad := c.Expect == "bad_signature" || c.Expect == "malformed"
		if (err != nil) != bad {
			t.Errorf("%s: signature verification gave %v", c.Name, err)
		}
	}
}
