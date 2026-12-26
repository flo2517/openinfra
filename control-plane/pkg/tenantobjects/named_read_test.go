package tenantobjects

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
)

// countedConn tells its counter when it is closed.
type countedConn struct {
	net.Conn
	open   *atomic.Int64
	closed atomic.Bool
}

func (c *countedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.open.Add(-1)
	}
	return c.Conn.Close()
}

// A node serves eight connections of one tenant at once. A log has many more objects than that, so each read must give
// its connection back.
func TestReadNamedBlobGivesItsConnectionBack(t *testing.T) {
	node := startNode(t, 1)
	content := []byte("a sealed batch")
	id, ok := root([]Hash{LeafHash(content)})
	if !ok {
		t.Fatal("no blob id")
	}
	node.blobs[id] = content
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(Config{Key: key, Keys: namedNodeKeys{node}})
	if err != nil {
		t.Fatal(err)
	}
	var open, dialled atomic.Int64
	store.dialer.options = append(store.dialer.options, grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		open.Add(1)
		dialled.Add(1)
		return &countedConn{Conn: conn, open: &open}, nil
	}))
	for range 12 {
		var got bytes.Buffer
		if err := store.ReadNamedBlob(context.Background(), node.address, id[:], uint64(len(content)), 1024, &got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), content) {
			t.Fatalf("read %q", got.Bytes())
		}
	}
	if dialled.Load() == 0 {
		t.Fatal("no connection was counted")
	}
	for deadline := time.Now().Add(5 * time.Second); open.Load() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections are still open after the reads", open.Load())
		}
	}
}
