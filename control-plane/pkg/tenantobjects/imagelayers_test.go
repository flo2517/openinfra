package tenantobjects

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/imagelayers"
)

// storeAdapter lets imagelayers write through the store, as tenantctl images
// push-layers does.
type storeAdapter struct{ store *Store }

func (a storeAdapter) Put(ctx context.Context, name string, source io.Reader, nodes []string, replace bool) error {
	addresses := make([]NodeAddress, 0, len(nodes))
	for _, value := range nodes {
		address, err := ParseNodeAddress(value)
		if err != nil {
			return err
		}
		addresses = append(addresses, address)
	}
	_, err := a.store.Put(ctx, name, source, addresses, replace)
	return err
}

// TestPushedLayerComesBackWithItsDigestWhenANodeIsDownAndAnotherLies covers the
// tenant side of ADR-077 L1: push a layer through the store, then read it back
// with one holder stopped and another serving damaged bytes. The bytes that
// come back must hash to the digest in the layer's name.
func TestPushedLayerComesBackWithItsDigestWhenANodeIsDownAndAnotherLies(t *testing.T) {
	f := newFixture(t, 3)
	layerBytes := pattern(LeafSize*2 + 17)
	sum := sha256.Sum256(layerBytes)
	hexDigest := hex.EncodeToString(sum[:])

	dir := t.TempDir()
	path := filepath.Join(dir, hexDigest)
	if err := os.WriteFile(path, layerBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var nodes []string
	for _, address := range f.addresses() {
		nodes = append(nodes, address.String())
	}
	manifest, err := imagelayers.PushLayers(context.Background(), storeAdapter{store: f.store},
		[]imagelayers.Layer{{Digest: "sha256:" + hexDigest, Path: path}}, nodes)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if len(manifest.Layers) != 1 {
		t.Fatalf("manifest: %+v", manifest)
	}

	// The read meets the holders in index order. The first holder serves damaged
	// bytes and the second is stopped, so the read must meet both before the third.
	objects, err := f.store.List()
	if err != nil {
		t.Fatal(err)
	}
	var holders []string
	for _, object := range objects {
		if object.Name == "layers/"+hexDigest {
			holders = object.Holders
		}
	}
	if len(holders) != 3 {
		t.Fatalf("want three holders, got %v", holders)
	}
	f.node(holders[0]).set(func() { f.node(holders[0]).damage = true })
	f.node(holders[1]).server.Stop()

	out := filepath.Join(t.TempDir(), "layer")
	failed, err := f.store.Get(context.Background(), "layers/"+hexDigest, out)
	if err != nil {
		t.Fatalf("get with one node down and one lying: %v (failures %v)", err, failed)
	}
	back, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got := sha256.Sum256(back)
	if hex.EncodeToString(got[:]) != hexDigest {
		t.Fatalf("the layer that came back does not match its digest")
	}
	if len(failed) != 2 {
		t.Fatalf("the damaged and the stopped holder must both be reported, got %v", failed)
	}
	if !strings.HasPrefix(manifest.Layers[0].Digest, "sha256:") {
		t.Fatalf("manifest digest: %+v", manifest.Layers[0])
	}
}
