//go:build e2e

package tenantobjects

// The writer of tests/e2e/suites/95-object-storage.sh: it stores one object on
// real nodes under a write grant (ADR-068 Amendment 2), as an Agent would, and
// tries the writes a node must refuse. It signs the grant itself, from the
// layout the Amendment fixes.

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
)

// e2eSeed reads a 32-byte Ed25519 seed file.
func e2eSeed(t *testing.T, name string) ed25519.PrivateKey {
	t.Helper()
	seed, err := os.ReadFile(env(t, name))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("%s: %v", name, err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// e2eStore puts blob under name on node, with grant.
func e2eStore(ctx context.Context, n *node, grant *storagev1.WriteGrant, name string, blob []byte) error {
	stream, err := n.client.PutGrantedBlob(ctx)
	if err != nil {
		return err
	}
	id, _ := root([]Hash{LeafHash(blob)})
	// A refusal ends the stream: its status is what CloseAndRecv returns.
	if stream.Send(&storagev1.PutGrantedBlobRequest{Part: &storagev1.PutGrantedBlobRequest_Header{
		Header: &storagev1.PutGrantedBlobHeader{Grant: grant, Name: name, BlobId: id[:], SizeBytes: uint64(len(blob))},
	}}) == nil {
		_ = stream.Send(&storagev1.PutGrantedBlobRequest{Part: &storagev1.PutGrantedBlobRequest_Data{Data: blob}})
	}
	_, err = stream.CloseAndRecv()
	return err
}

// TestE2EGrantedWrite signs, with the tenant's storage key E2E_STORAGE_KEY and
// its grant key E2E_GRANT_SEED, a write grant of lease E2E_LEASE for the Agent
// whose identity seed is E2E_WRITER_KEY, on the nodes E2E_NODES. The Agent
// stores E2E_FILE (at most 1 MiB) as E2E_NAME on each; the blob identifier goes
// to E2E_BLOB_OUT. Then each node must refuse a stream outside the grant,
// another lease's name and an expired grant, and the first node a caller whose
// key is E2E_STRANGER_KEY.
func TestE2EGrantedWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rpc, err := blockchainbridge.NewRPCClient(env(t, "E2E_CHAIN"), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	genesisHex, err := rpc.BlockHash(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := hex.DecodeString(strings.TrimPrefix(genesisHex, "0x"))
	if err != nil || len(genesis) != 32 {
		t.Fatalf("genesis %q: %v", genesisHex, err)
	}
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	header, err := rpc.HeaderAt(ctx, head)
	if err != nil {
		t.Fatal(err)
	}
	height, err := header.BlockNumber()
	if err != nil {
		t.Fatal(err)
	}
	lease, err := strconv.ParseUint(env(t, "E2E_LEASE"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	mldsa, err := compositesig.ReadSeedFile(env(t, "E2E_GRANT_SEED"))
	if err != nil {
		t.Fatal(err)
	}
	grantKey, err := NewGrantKey(e2eSeed(t, "E2E_STORAGE_KEY"), mldsa)
	if err != nil {
		t.Fatal(err)
	}
	defer grantKey.Wipe()

	writerKey := e2eSeed(t, "E2E_WRITER_KEY")
	writer := [32]byte(writerKey.Public().(ed25519.PublicKey))
	var addresses []NodeAddress
	for _, value := range strings.Split(env(t, "E2E_NODES"), ",") {
		address, err := ParseNodeAddress(value)
		if err != nil {
			t.Fatal(err)
		}
		addresses = append(addresses, address)
	}

	// "OIWG", version 1, genesis, lease, agent, streams (stdout), day and total
	// limits, expiry height, the nodes. Little-endian.
	sign := func(expiry uint64) *storagev1.WriteGrant {
		body := append([]byte("OIWG\x01"), genesis...)
		body = binary.LittleEndian.AppendUint64(body, lease)
		body = append(body, writer[:]...)
		body = append(body, 1)
		for _, number := range []uint64{1 << 20, 1 << 20, expiry} {
			body = binary.LittleEndian.AppendUint64(body, number)
		}
		body = append(body, byte(len(addresses)))
		for _, address := range addresses {
			body = append(body, address.Account[:]...)
		}
		signature, err := grantKey.key.Sign("openinfra/storage-write-grant/v1", body)
		if err != nil {
			t.Fatal(err)
		}
		return &storagev1.WriteGrant{Body: body, PublicKey: grantKey.PublicKey(), Signature: signature}
	}

	blob, err := os.ReadFile(env(t, "E2E_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	name := env(t, "E2E_NAME")
	stderrName := strings.Replace(name, "/stdout/", "/stderr/", 1)
	otherLease := strings.Replace(name, "/"+strconv.FormatUint(lease, 10)+"/", "/"+strconv.FormatUint(lease+1, 10)+"/", 1)
	if stderrName == name || otherLease == name {
		t.Fatalf("E2E_NAME %q is not a stdout name of lease %d", name, lease)
	}
	id, _ := root([]Hash{LeafHash(blob)})
	if err := os.WriteFile(env(t, "E2E_BLOB_OUT"), []byte(hex.EncodeToString(id[:])), 0o600); err != nil {
		t.Fatal(err)
	}
	good, expired := sign(height+600), sign(1)

	dial := func(key ed25519.PrivateKey, address NodeAddress) *node {
		certificate, err := clientCertificate(key)
		if err != nil {
			t.Fatal(err)
		}
		n, err := (&dialer{certificate: certificate, keys: Registry{RPC: rpc}}).dial(ctx, address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.close() })
		return n
	}
	refused := func(what string, err error) {
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s: %v, not a refusal", what, err)
		}
	}
	for _, address := range addresses {
		n := dial(writerKey, address)
		if err := e2eStore(ctx, n, good, name, blob); err != nil {
			t.Fatalf("%s: the granted write: %v", address, err)
		}
		refused(address.String()+": a stream outside the grant", e2eStore(ctx, n, good, stderrName, blob))
		refused(address.String()+": another lease's name", e2eStore(ctx, n, good, otherLease, blob))
		refused(address.String()+": an expired grant", e2eStore(ctx, n, expired, name, blob))
	}
	refused("a caller that is not the writer", e2eStore(ctx, dial(e2eSeed(t, "E2E_STRANGER_KEY"), addresses[0]), good, name, blob))
}
