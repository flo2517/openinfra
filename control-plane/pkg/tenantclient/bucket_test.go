package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"testing"
	"time"
)

func repeated(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

// The same bytes are asserted against the runtime's own encoding in
// blockchain/runtime (bucket_storage_call_encodings_and_holder_rule).
func TestBucketStorageCallEncodings(t *testing.T) {
	bucketID := [32]byte(repeated(1, 32))
	pointer := BucketPointer{
		Sequence: 2, ManifestID: [16]byte(repeated(3, 16)), BlobID: [32]byte(repeated(4, 32)),
		Holders: [][32]byte{[32]byte(repeated(5, 32)), [32]byte(repeated(6, 32))},
	}
	call, err := EncodeSetManifestCall(bucketID, pointer)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{23, 0}
	want = append(want, repeated(1, 32)...)
	want = binary.LittleEndian.AppendUint64(want, 2)
	want = append(want, repeated(3, 16)...)
	want = append(want, repeated(4, 32)...)
	want = append(want, 2<<2)
	want = append(want, repeated(5, 32)...)
	want = append(want, repeated(6, 32)...)
	if !bytes.Equal(call, want) {
		t.Fatalf("set_manifest\n got %x\nwant %x", call, want)
	}
	if got := EncodeRemoveBucketCall(bucketID); !bytes.Equal(got, append([]byte{23, 1}, repeated(1, 32)...)) {
		t.Fatalf("remove_bucket: %x", got)
	}
}

// The bytes are the ones the runtime's own record encodes to, in
// blockchain/runtime (bucket_record_encoding_matches_the_tenant_client).
func TestBucketRecordDecoding(t *testing.T) {
	record := binary.LittleEndian.AppendUint64(nil, 7)
	record = append(record, repeated(3, 16)...)
	record = append(record, repeated(4, 32)...)
	record = append(record, 2<<2)
	record = append(record, repeated(5, 32)...)
	record = append(record, repeated(6, 32)...)
	record = binary.LittleEndian.AppendUint32(record, 9)
	record = binary.LittleEndian.AppendUint64(record, 10)

	pointer, err := decodeBucketPointer(record)
	if err != nil {
		t.Fatal(err)
	}
	if pointer.Sequence != 7 || pointer.ManifestID[0] != 3 || pointer.BlobID[31] != 4 ||
		len(pointer.Holders) != 2 || pointer.Holders[1][0] != 6 {
		t.Fatalf("%+v", pointer)
	}
	for _, bad := range [][]byte{nil, record[:len(record)-1], append(bytes.Clone(record), 0)} {
		if _, err := decodeBucketPointer(bad); err == nil {
			t.Fatalf("a record of %d bytes decoded", len(bad))
		}
	}
}

// A wallet pinned to one chain signs no publication or removal for a node that
// answers another one.
func TestBucketCallsRefuseANodeThatDiffersFromThePin(t *testing.T) {
	node := &fakeSubmitNode{genesis: [32]byte{0x22}}
	srv := node.serve(t)
	defer srv.Close()
	client, err := NewClient(srv.URL, make([]byte, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	client.PinGenesis([32]byte{0x11})
	ctx := context.Background()
	if err := client.SetManifest(ctx, [32]byte{1}, BucketPointer{Sequence: 1}, time.Second); err == nil {
		t.Fatal("set_manifest: a node with another genesis must be refused before signing")
	}
	if err := client.RemoveBucket(ctx, [32]byte{1}, time.Second); err == nil {
		t.Fatal("remove_bucket: a node with another genesis must be refused before signing")
	}
	if node.submitted != 0 {
		t.Fatalf("nothing may be submitted, got %d submissions", node.submitted)
	}
}
