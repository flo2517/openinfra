package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
	"google.golang.org/protobuf/proto"
)

// A rerun with the same salt must rebuild the same spec: a changed spec is a second request the chain pays
// for. The first submit writes its spec hash and its image signature before it pays; a rerun refuses a
// different hash before anything is paid.
func TestAChangedSpecUnderTheSameSaltIsRefusedBeforePaying(t *testing.T) {
	var first, other [32]byte
	first[0], other[0] = 1, 2
	saved := submitRecord{SpecHash: hexOf32(first)}
	if err := checkSubmitRecord(saved, other); !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a different spec under the same salt: got %v, want errSubmitSpecChanged", err)
	}
	if err := checkSubmitRecord(saved, first); err != nil {
		t.Fatalf("the same spec under the same salt must go on: %v", err)
	}
}

func TestTheSubmitRecordReadsBackWithOwnerOnlyMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "submit-abcd.json")
	want := submitRecord{Salt: "abcd", SpecHash: "ff", ImageSignature: "c2ln"}
	if err := saveSubmitRecord(path, want); err != nil {
		t.Fatal(err)
	}
	got, found, err := loadSubmitRecord(path)
	if err != nil || !found || got != want {
		t.Fatalf("read back %+v found=%v err=%v, want %+v", got, found, err, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}
}

func TestAMissingSubmitRecordIsNotAnError(t *testing.T) {
	_, found, err := loadSubmitRecord(filepath.Join(t.TempDir(), "nothing.json"))
	if err != nil || found {
		t.Fatalf("missing record: found=%v err=%v, want found=false and no error", found, err)
	}
}

// The image signature is randomised: two signings of the same image differ. So the first signature is kept
// in the record and a rerun reuses it, and the stored bytes decode to the same signature.
func TestTheImageSignatureIsKeptAndReused(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "image.key")
	if _, err := tenantclient.CreateImageSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := tenantclient.LoadImageSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	const image = "registry.example/app@sha256:0000000000000000000000000000000000000000000000000000000000000001"
	a, err := tenantclient.SignImageDigest(key, image)
	if err != nil {
		t.Fatal(err)
	}
	b, err := tenantclient.SignImageDigest(key, image)
	if err != nil {
		t.Fatal(err)
	}
	if proto.Equal(a, b) {
		t.Fatal("two signings gave the same bytes: the signature is not randomised, the reuse guard is not needed")
	}
	encoded, err := encodeImageSignature(a)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeImageSignature(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(decoded, a) {
		t.Fatal("the stored signature decodes to other bytes")
	}
}

// A rerun without --image-key of a salt that was submitted with one builds another spec: refused before paying.
func TestARerunWithoutTheImageKeyOfAnImageSubmitIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "submit-abcd.json")
	if err := refuseRerunWithoutImageKey(path); err != nil {
		t.Fatalf("a salt with no record must go on: %v", err)
	}
	if err := saveSubmitRecord(path, submitRecord{Salt: "abcd", SpecHash: "ff"}); err != nil {
		t.Fatal(err)
	}
	if err := refuseRerunWithoutImageKey(path); !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a rerun without the image key: got %v, want errSubmitSpecChanged", err)
	}
}
