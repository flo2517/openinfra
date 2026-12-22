package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// uploadSink is a storage node that takes every upload and keeps nothing.
type uploadSink struct {
	storagev1.UnimplementedStorageNodeServiceServer
}

func (uploadSink) PutBlob(stream storagev1.StorageNodeService_PutBlobServer) error {
	header := &storagev1.PutBlobHeader{}
	for {
		message, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&storagev1.PutBlobResponse{BlobId: header.BlobId, SizeBytes: header.SizeBytes})
		}
		if err != nil {
			return err
		}
		if h := message.GetHeader(); h != nil {
			header = h
		}
	}
}

// startChainAndNode serves three provider accounts from one node, and the JSON
// RPC that registers them and answers the genesis hash. It returns the RPC's
// address and the --nodes value.
func startChainAndNode(t *testing.T, genesis [32]byte) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
		ClientAuth:   tls.RequireAnyClientCert,
	})))
	storagev1.RegisterStorageNodeServiceServer(server, uploadSink{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	records := map[string]string{}
	var nodes []string
	for i := byte(1); i <= 3; i++ {
		account := [32]byte{i}
		record := append(append(make([]byte, 32), public...), 1)
		records[blockchainbridge.MapStorageKey("ProviderRegistry", "Providers", account[:])] = "0x" + hex.EncodeToString(record)
		nodes = append(nodes, tenantobjects.NodeAddress{Account: account, HostPort: listener.Addr().String()}.String())
	}
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch request.Method {
		case "chain_getBlockHash":
			result = "0x" + hex.EncodeToString(genesis[:])
		case "chain_getFinalizedHead":
			result = "0x" + strings.Repeat("ab", 32)
		case "state_getStorage":
			key, _ := request.Params[0].(string)
			result = records[key]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result})
	}))
	t.Cleanup(rpc.Close)
	return rpc.URL, strings.Join(nodes, ",")
}

func TestObjectGrantNamesTheReaderAndTheObjects(t *testing.T) {
	genesis := [32]byte{0xaa}
	rpc, nodes := startChainAndNode(t, genesis)
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	if err := os.WriteFile(path("storage.key"), bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Save(path("root")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("data"), []byte("a layer"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runObject(args, &out, io.Discard)
		return out.String(), err
	}
	common := []string{"--index", path("index"), "--root", path("root"), "--key", path("storage.key"), "--chain", rpc}
	for _, name := range []string{"layer-a", "layer,b"} {
		if _, err := run(append([]string{"put", "--nodes", nodes, "--name", name, "--file", path("data")}, common...)...); err != nil {
			t.Fatal(err)
		}
	}
	reader := strings.Repeat("33", 32)
	grantArgs := func(extra ...string) []string {
		args := append([]string{"grant", "--reader", reader, "--lease", "7", "--out", path("grant")}, common...)
		return append(args, extra...)
	}

	// Without the ML-DSA half nothing is signed, and none is made on the way.
	if _, err := run(grantArgs("--name", "layer-a")...); err == nil || !strings.Contains(err.Error(), "grant-key") {
		t.Fatalf("got %v", err)
	}
	id, err := run("grant-key", "--key", path("storage.key"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path("storage.key.mldsa"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v, %v", info, err)
	}
	if again, err := run("grant-key", "--key", path("storage.key")); err != nil || again != id {
		t.Fatalf("the id changed: %q, %q, %v", id, again, err)
	}

	for what, args := range map[string][]string{
		"an unknown name": grantArgs("--name", "layer-c"),
		"no name":         grantArgs(),
		"a short reader":  grantArgs("--name", "layer-a", "--reader", "33"),
		"a bad lease":     grantArgs("--name", "layer-a", "--lease", "-1"),
		"too long a ttl":  grantArgs("--name", "layer-a", "--ttl", "721h"),
		"no ttl":          grantArgs("--name", "layer-a", "--ttl", "0s"),
		"another genesis": grantArgs("--name", "layer-a", "--genesis", strings.Repeat("bb", 32)),
	} {
		if _, err := run(args...); err == nil {
			t.Errorf("%s: accepted", what)
		}
		if _, err := os.Stat(path("grant")); err == nil {
			t.Fatalf("%s: a grant was written", what)
		}
	}

	out, err := run(grantArgs("--name", "layer-a", "--name", "layer,b", "--genesis", hex.EncodeToString(genesis[:]))...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "2 object(s) for lease 7") {
		t.Fatalf("printed %q", out)
	}
	data, err := os.ReadFile(path("grant"))
	if err != nil {
		t.Fatal(err)
	}
	grant := &storagev1.ReadGrant{}
	body := &storagev1.ReadGrantBody{}
	if err := proto.Unmarshal(data, grant); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(grant.Body, body); err != nil {
		t.Fatal(err)
	}
	if err := compositesig.Verify(grant.PublicKey, tenantobjects.GrantContext, grant.Body, grant.Signature); err != nil {
		t.Fatal(err)
	}
	listed := compositesig.ShortID(grant.PublicKey)
	if strings.TrimSpace(id) != hex.EncodeToString(listed[:]) {
		t.Fatal("grant-key printed another id than the grant's key has")
	}
	if hex.EncodeToString(body.ReaderKey) != reader || body.LeaseId != 7 || len(body.Blobs) != 2 ||
		!bytes.Equal(body.GenesisHash, genesis[:]) {
		t.Fatalf("body %v", body)
	}
	if left := time.Until(time.Unix(int64(body.NotAfterUnix), 0)); left < 23*time.Hour || left > 24*time.Hour {
		t.Fatalf("expires in %s", left)
	}
}
