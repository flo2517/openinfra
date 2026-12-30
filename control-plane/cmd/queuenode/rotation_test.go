package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
)

// rotationFixture is a replica whose provider account A has rotated to a present key K. The node
// key and the certificate files are on disk, as the program reads them.
type rotationFixture struct {
	dir, stateDir, certPath string
	account                 [32]byte
	present                 ed25519.PrivateKey
	genesis                 [32]byte
	signer                  *queuereplica.NodeSigner
	oldKey                  ed25519.PrivateKey
}

func newRotationFixture(t *testing.T) *rotationFixture {
	t.Helper()
	f := &rotationFixture{dir: t.TempDir(), genesis: [32]byte{9}}
	f.stateDir = filepath.Join(f.dir, "state")
	if err := initReplica([]string{"--store-dir", filepath.Join(f.dir, "store"), "--state-dir", f.stateDir}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	signer, err := queuereplica.LoadNodeKey(queuereplica.NodeKeyPath(f.stateDir))
	if err != nil {
		t.Fatal(err)
	}
	f.signer = signer
	oldPub, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(f.account[:], oldPub)
	f.oldKey = oldPriv
	_, presentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.present = presentPriv
	f.certPath = filepath.Join(f.dir, "replica.cert.json")
	return f
}

// certSignedBy writes the replica's certificate, signed by key, and returns nothing; the program
// reads the file at start.
func (f *rotationFixture) certSignedBy(t *testing.T, key ed25519.PrivateKey) {
	t.Helper()
	now := time.Now()
	c := queuereplica.Certificate{Genesis: f.genesis, Provider: f.account, NodeKey: f.signer.PublicKey(),
		Purpose: queuereplica.Purpose, IssuedAt: uint64(now.Add(-time.Minute).Unix()), NotAfter: uint64(now.Add(time.Hour).Unix())}
	copy(c.Signature[:], ed25519.Sign(key, queuereplica.Message(c)))
	raw := []byte(`{"genesis":"` + hex.EncodeToString(c.Genesis[:]) + `","provider":"` + hex.EncodeToString(c.Provider[:]) +
		`","node_key":"` + hex.EncodeToString(c.NodeKey[:]) + `","purpose":"` + c.Purpose + `","issued_at":` +
		strconv.FormatUint(c.IssuedAt, 10) + `,"not_after":` + strconv.FormatUint(c.NotAfter, 10) + `,"signature":"` + hex.EncodeToString(c.Signature[:]) + `"}`)
	if err := os.WriteFile(f.certPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// start opens the node as the program does, with the given present-key reader.
func (f *rotationFixture) start(t *testing.T, present func(context.Context, [32]byte) ([32]byte, error)) error {
	t.Helper()
	node, store, err := openNode(nodeSetup{MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
		PresentKey: present, ListenAddr: "127.0.0.1:0", StoreDir: filepath.Join(f.dir, "store"), StateDir: f.stateDir,
		ReplayDir: filepath.Join(f.dir, "replay"), Genesis: f.genesis, Provider: f.account,
		NodeKeyFile: queuereplica.NodeKeyPath(f.stateDir), CertFile: f.certPath,
		Registry: staticChain{height: 1}, Leases: noLeases{}, Admissions: queueregistry.NewStore(),
	})
	if err != nil {
		return err
	}
	store.Close()
	_ = node
	return nil
}

// QG73, case F: after the rotation, a certificate signed by the old account key is refused.
func TestOldKeyCertificateIsRefusedAfterRotation(t *testing.T) {
	f := newRotationFixture(t)
	f.certSignedBy(t, f.oldKey)
	presentKey := func(_ context.Context, _ [32]byte) ([32]byte, error) {
		var k [32]byte
		copy(k[:], f.present.Public().(ed25519.PublicKey))
		return k, nil
	}
	if err := f.start(t, presentKey); err == nil {
		t.Fatal("a certificate under the old key must not start a rotated provider")
	}
}

// QG73, case G: after the rotation, a certificate signed by the present key starts the node.
func TestPresentKeyCertificateStartsAfterRotation(t *testing.T) {
	f := newRotationFixture(t)
	f.certSignedBy(t, f.present)
	presentKey := func(_ context.Context, _ [32]byte) ([32]byte, error) {
		var k [32]byte
		copy(k[:], f.present.Public().(ed25519.PublicKey))
		return k, nil
	}
	if err := f.start(t, presentKey); err != nil {
		t.Fatalf("a certificate under the present key must start: %v", err)
	}
}

// QG73: if the present key cannot be read, the node refuses to start and says why. It does not
// fall back to the account key.
func TestUnreadablePresentKeyRefusesTheStart(t *testing.T) {
	f := newRotationFixture(t)
	f.certSignedBy(t, f.oldKey)
	failing := func(_ context.Context, _ [32]byte) ([32]byte, error) {
		return [32]byte{}, errors.New("rpc down")
	}
	err := f.start(t, failing)
	if err == nil || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("an unreadable present key must refuse the start with the reason, got %v", err)
	}
}
