package tenantclient

import (
	"bytes"
	"encoding/binary"
	"testing"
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
