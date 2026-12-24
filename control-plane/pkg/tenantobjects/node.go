package tenantobjects

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/internal/storagedirectory"
)

// NodeAddress names a storage node as the tenant configures it:
// <provider account in hex>@<host>:<port> (ADR-068 §3). The account says who
// must answer; the address is never taken from the chain.
type NodeAddress struct {
	Account  [32]byte
	HostPort string
}

// ParseNodeAddress parses the <account>@<host>:<port> form.
func ParseNodeAddress(value string) (NodeAddress, error) {
	var address NodeAddress
	account, hostPort, ok := strings.Cut(strings.TrimSpace(value), "@")
	decoded, err := hex.DecodeString(strings.TrimPrefix(account, "0x"))
	if !ok || err != nil || len(decoded) != len(address.Account) {
		return address, fmt.Errorf("node %q: want <64 hex digits of the provider account>@<host>:<port>", value)
	}
	host, port, err := net.SplitHostPort(hostPort)
	number, numberErr := strconv.Atoi(port)
	if err != nil || host == "" || numberErr != nil || number < 1 || number > 65535 {
		return address, fmt.Errorf("node %q: %q is not <host>:<port>", value, hostPort)
	}
	copy(address.Account[:], decoded)
	address.HostPort = hostPort
	return address, nil
}

func (a NodeAddress) String() string {
	return hex.EncodeToString(a.Account[:]) + "@" + a.HostPort
}

// KeyResolver says which TLS key the node of a provider account must present.
type KeyResolver interface {
	NodeKey(ctx context.Context, account [32]byte) ([32]byte, error)
}

// Provider statuses of pallet-provider-registry::ProviderStatus, pinned
// against the runtime source by a test.
const (
	providerSuspended = 3
	providerRemoved   = 4
)

// Registry resolves node keys from the finalized provider registry.
type Registry struct {
	RPC *blockchainbridge.RPCClient
}

// NodeKey returns the registered public key of account at the finalized head.
// An unregistered, suspended or removed provider is refused, and so is any
// read that fails.
func (r Registry) NodeKey(ctx context.Context, account [32]byte) ([32]byte, error) {
	head, err := r.RPC.FinalizedHead(ctx)
	if err != nil {
		return [32]byte{}, fmt.Errorf("read the finalized head: %w", err)
	}
	return r.keyAt(ctx, account, head)
}

func (r Registry) keyAt(ctx context.Context, account [32]byte, head string) ([32]byte, error) {
	var key [32]byte
	record, found, err := r.RPC.Storage(ctx,
		blockchainbridge.MapStorageKey("ProviderRegistry", "Providers", account[:]), head)
	if err != nil {
		return key, fmt.Errorf("read the provider registry: %w", err)
	}
	if !found {
		return key, fmt.Errorf("account %x is not a registered provider", account)
	}
	// owner 32 + public_key 32 + status 1.
	if len(record) != 65 {
		return key, fmt.Errorf("the provider record of %x is %d bytes, expected 65", account, len(record))
	}
	if status := record[64]; status == providerSuspended || status >= providerRemoved {
		return key, fmt.Errorf("provider %x is suspended or removed", account)
	}
	copy(key[:], record[32:64])
	return key, nil
}

// clientCertificate is a self-signed certificate over the tenant's storage
// key. The node judges the key alone.
func clientCertificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "openinfra-storage-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("storage client certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// pinnedTLSConfig accepts exactly the node whose certificate key is nodeKey.
func pinnedTLSConfig(certificate tls.Certificate, nodeKey [32]byte) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pki.CurvePreferences(),
		Certificates:     []tls.Certificate{certificate},
		// A node's certificate is self-signed: there is no authority to chain
		// it to. VerifyConnection replaces the chain check with the key the
		// finalized registry names, and runs on every handshake, resumed ones
		// included. TLS itself proves the node holds that key.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if err := pki.RequireEd25519Leaf(state); err != nil {
				return err
			}
			presented, _ := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			if !presented.Equal(ed25519.PublicKey(nodeKey[:])) {
				return errors.New("the node does not hold the registered key of this provider")
			}
			return nil
		},
	}
}

// node is one open connection to a storage node.
type node struct {
	address NodeAddress
	conn    *grpc.ClientConn
	client  storagev1.StorageNodeServiceClient
}

func (n *node) close() { _ = n.conn.Close() }

// put uploads a blob of size bytes named id.
func (n *node) put(ctx context.Context, id Hash, blob io.Reader, size uint64) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := n.client.PutBlob(ctx)
	if err != nil {
		return err
	}
	send := func(message *storagev1.PutBlobRequest) (stopped bool, err error) {
		err = stream.Send(message)
		// On EOF the node has already answered: its status is the error.
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		return false, err
	}
	stopped, err := send(&storagev1.PutBlobRequest{Part: &storagev1.PutBlobRequest_Header{
		Header: &storagev1.PutBlobHeader{BlobId: id[:], SizeBytes: size},
	}})
	chunk := make([]byte, LeafSize)
	for !stopped && err == nil {
		read, readErr := io.ReadFull(blob, chunk)
		if read > 0 {
			stopped, err = send(&storagev1.PutBlobRequest{Part: &storagev1.PutBlobRequest_Data{Data: chunk[:read]}})
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read the blob to upload: %w", readErr)
		}
	}
	if err != nil {
		return err
	}
	_, err = stream.CloseAndRecv()
	return err
}

// anyBlobSize lets get take the size the node declares, which must be that of
// a padded blob: a manifest pointer does not carry one.
const anyBlobSize = 0

// get downloads the blob id, which must be size bytes (or anyBlobSize), and calls accept with
// each leaf after checking it against id. Nothing the node says is trusted:
// the leaf hashes must rebuild id, and each leaf must match its hash.
func (n *node) get(ctx context.Context, id Hash, size uint64, accept func(index, count uint64, leaf []byte) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := n.client.GetBlob(ctx, &storagev1.GetBlobRequest{BlobId: id[:]})
	if err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	header := first.GetHeader()
	if size == anyBlobSize {
		if header == nil || !isBlobSize(header.SizeBytes) {
			return ErrCorrupt
		}
		size = header.SizeBytes
	}
	count := (size + LeafSize - 1) / LeafSize
	if header == nil || header.SizeBytes != size || uint64(len(header.LeafHashes)) != count {
		return ErrCorrupt
	}
	leaves := make([]Hash, count)
	for i, leafHash := range header.LeafHashes {
		if len(leafHash) != len(Hash{}) {
			return ErrCorrupt
		}
		copy(leaves[i][:], leafHash)
	}
	if rebuilt, ok := root(leaves); !ok || rebuilt != id {
		return ErrCorrupt
	}
	for index := uint64(0); index < count; index++ {
		message, err := stream.Recv()
		// The node bounds a whole download. Unless it is this client's own
		// time that ran out, the rest is fetched leaf by leaf.
		if status.Code(err) == codes.DeadlineExceeded && ctx.Err() == nil {
			return n.rest(ctx, id, leaves, size, index, accept)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return ErrCorrupt
			}
			return err
		}
		leaf := message.GetLeaf()
		want := min(uint64(LeafSize), size-index*LeafSize)
		if uint64(len(leaf)) != want || LeafHash(leaf) != leaves[index] {
			return ErrCorrupt
		}
		if err := accept(index, count, leaf); err != nil {
			return err
		}
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		if err == nil {
			return ErrCorrupt
		}
		return err
	}
	return nil
}

// rest downloads the leaves from index on, one call each, and checks each
// against the hashes get has already tied to id.
func (n *node) rest(ctx context.Context, id Hash, leaves []Hash, size, index uint64,
	accept func(index, count uint64, leaf []byte) error) error {
	count := uint64(len(leaves))
	for ; index < count; index++ {
		response, err := n.client.ChallengeBlob(ctx, &storagev1.ChallengeBlobRequest{BlobId: id[:], LeafIndex: index})
		if err != nil {
			return err
		}
		want := min(uint64(LeafSize), size-index*LeafSize)
		if uint64(len(response.Leaf)) != want || LeafHash(response.Leaf) != leaves[index] {
			return ErrCorrupt
		}
		if err := accept(index, count, response.Leaf); err != nil {
			return err
		}
	}
	return nil
}

// leaf asks for one leaf of a blob of count leaves and checks its path, which
// ties it to id.
func (n *node) leaf(ctx context.Context, id Hash, index, count uint64) ([]byte, error) {
	response, err := n.client.ChallengeBlob(ctx, &storagev1.ChallengeBlobRequest{BlobId: id[:], LeafIndex: index})
	if err != nil {
		return nil, err
	}
	path := make([]Hash, len(response.Path))
	for i, sibling := range response.Path {
		if len(sibling) != len(Hash{}) {
			return nil, ErrCorrupt
		}
		copy(path[i][:], sibling)
	}
	if !verifyPath(id, response.Leaf, index, count, path) {
		return nil, ErrCorrupt
	}
	return response.Leaf, nil
}

// challenge asks for one leaf and checks its path (ADR-068 §7).
func (n *node) challenge(ctx context.Context, id Hash, index, count uint64) error {
	_, err := n.leaf(ctx, id, index, count)
	return err
}

func (n *node) delete(ctx context.Context, id Hash) error {
	_, err := n.client.DeleteBlob(ctx, &storagev1.DeleteBlobRequest{BlobId: id[:]})
	return err
}

// dialer opens connections to nodes under the tenant's storage key.
type dialer struct {
	certificate tls.Certificate
	keys        KeyResolver
	// options are added to every connection; tests reach in-memory nodes.
	options []grpc.DialOption
	// allowPrivate is the development switch of the address rules.
	allowPrivate bool
	// guarded are the holders whose address came from a storage record.
	guarded sync.Map
}

// guard makes every dial of holder follow the rules of record addresses.
func (d *dialer) guard(holder string) { d.guarded.Store(holder, true) }

func (d *dialer) dial(ctx context.Context, address NodeAddress) (*node, error) {
	nodeKey, err := d.keys.NodeKey(ctx, address.Account)
	if err != nil {
		return nil, err
	}
	target := address.HostPort
	if _, fromRecord := d.guarded.Load(address.String()); fromRecord {
		if target, err = storagedirectory.Resolve(ctx, target, d.allowPrivate); err != nil {
			return nil, err
		}
	}
	return d.connect(address, target, pinnedTLSConfig(d.certificate, nodeKey))
}

// connect opens a connection to target, which is dialled as it is.
func (d *dialer) connect(address NodeAddress, target string, config *tls.Config) (*node, error) {
	options := append([]grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(config)),
		// The header carries every leaf hash; a leaf is 1 MiB.
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(2 * LeafSize)),
	}, d.options...)
	conn, err := grpc.NewClient("passthrough:///"+target, options...)
	if err != nil {
		return nil, err
	}
	return &node{address: address, conn: conn, client: storagev1.NewStorageNodeServiceClient(conn)}, nil
}
