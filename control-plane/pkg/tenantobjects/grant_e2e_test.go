//go:build e2e

package tenantobjects

// The reader of tests/e2e/suites/95-object-storage.sh: it presents a grant that
// `tenantctl object grant` wrote to a real node, as an Agent would. It is a
// test because no command of the tenant reads under a grant, nor makes a lease
// for a chosen provider.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func env(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is not set", name)
	}
	return value
}

func grantFile(t *testing.T, path string) (*storagev1.ReadGrant, *storagev1.ReadGrantBody) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	grant := &storagev1.ReadGrant{}
	if err := proto.Unmarshal(data, grant); err != nil {
		t.Fatal(err)
	}
	return grant, decodeBody(t, grant)
}

// TestE2ECreateLease makes, with the key E2E_BRIDGE_KEY (a PKCS#8 file), whose
// account then holds it, a lease E2E_LEASE of one hour for the provider account E2E_PROVIDER, and writes
// the account that holds it to E2E_CONSUMER_OUT.
func TestE2ECreateLease(t *testing.T) {
	rpc, err := blockchainbridge.NewRPCClient(env(t, "E2E_CHAIN"), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	registrar, err := blockchainbridge.NewRegistrarFromPKCS8File(rpc, env(t, "E2E_BRIDGE_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	account, err := hex.DecodeString(env(t, "E2E_PROVIDER"))
	if err != nil || len(account) != 32 {
		t.Fatalf("E2E_PROVIDER: %v", err)
	}
	lease, err := strconv.ParseUint(env(t, "E2E_LEASE"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	made, err := registrar.EnsureLeaseCreated(ctx, lease, [32]byte(account), [32]byte{1}, 1200)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env(t, "E2E_CONSUMER_OUT"), []byte(hex.EncodeToString(made.Consumer[:])), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestE2EGrantedRead asks the node E2E_NODE, with the key of the 32-byte seed
// file E2E_READER_KEY and the grant E2E_GRANT, for the first blob named by
// E2E_BLOB_OF (a grant file too). E2E_EXPECT is `ok` or `refused`.
func TestE2EGrantedRead(t *testing.T) {
	seed, err := os.ReadFile(env(t, "E2E_READER_KEY"))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("the reader key: %v", err)
	}
	certificate, err := clientCertificate(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	rpc, err := blockchainbridge.NewRPCClient(env(t, "E2E_CHAIN"), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	address, err := ParseNodeAddress(env(t, "E2E_NODE"))
	if err != nil {
		t.Fatal(err)
	}
	grant, _ := grantFile(t, env(t, "E2E_GRANT"))
	_, wanted := grantFile(t, env(t, "E2E_BLOB_OF"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	node, err := (&dialer{certificate: certificate, keys: Registry{RPC: rpc}}).dial(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer node.close()

	// An object with a copy per holder has one blob for each holder, and this
	// node holds only its own copy. The grant lists them all, so each one is
	// asked for: the blob this node holds is the one it returns.
	type readResult struct {
		id        Hash
		hashes    []Hash
		get       error
		challenge error
	}
	read := func(id Hash) readResult {
		r := readResult{id: id}
		// Both reads a grant allows: the whole blob, and one leaf of it.
		stream, err := node.client.GetBlob(ctx, &storagev1.GetBlobRequest{BlobId: id[:], Grant: grant})
		if err == nil {
			var message *storagev1.GetBlobResponse
			for count := 0; ; count++ {
				if message, err = stream.Recv(); err != nil {
					break
				}
				if count > 0 {
					r.hashes = append(r.hashes, LeafHash(message.GetLeaf()))
				}
			}
		}
		r.get = err
		_, r.challenge = node.client.ChallengeBlob(ctx, &storagev1.ChallengeBlobRequest{BlobId: id[:], Grant: grant})
		return r
	}
	var reads []readResult
	for _, granted := range wanted.Blobs {
		reads = append(reads, read(Hash(granted.BlobId)))
	}

	switch env(t, "E2E_EXPECT") {
	case "ok":
		var last readResult
		found := false
		for _, r := range reads {
			last = r
			if rebuilt, ok := root(r.hashes); ok && rebuilt == r.id && r.challenge == nil {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no granted blob came back from this node (%d granted; last read: %v, challenge: %v)",
				len(reads), last.get, last.challenge)
		}
	case "refused":
		for _, r := range reads {
			for what, got := range map[string]error{"get": r.get, "challenge": r.challenge} {
				if status.Code(got) != codes.PermissionDenied {
					t.Errorf("blob %x, %s: %v, not a refusal", r.id[:], what, got)
				}
			}
			if len(r.hashes) != 0 {
				t.Errorf("blob %x: a refused read sent data", r.id[:])
			}
		}
	default:
		t.Fatal("E2E_EXPECT is `ok` or `refused`")
	}
}
