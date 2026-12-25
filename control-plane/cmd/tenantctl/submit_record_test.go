package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
	"google.golang.org/protobuf/proto"
)

// A rerun with the same salt must rebuild the same spec: a changed spec is a second request the chain pays
// for. The first submit publishes its spec hash and its image signature before it pays; a rerun refuses a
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
	dir := t.TempDir()
	salt := []byte{0xab, 0xcd}
	path := submitRecordPath(filepath.Join(dir, "wallet.key"), salt)
	want := submitRecord{Salt: "abcd", SpecHash: "ff", ImageSignature: "c2ln"}
	won, err := publishSubmitRecord(path, want)
	if err != nil || !won {
		t.Fatalf("publish: won=%v err=%v", won, err)
	}
	got, found, err := loadSubmitRecord(path, salt)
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

// Of two runs that publish at once, the first keeps its record and the second is told so; nothing is replaced.
func TestTheSecondPublishOfASubmitRecordDoesNotReplaceTheFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.submit-x.json")
	first := submitRecord{Salt: "ab", SpecHash: "01"}
	second := submitRecord{Salt: "ab", SpecHash: "02"}
	if won, err := publishSubmitRecord(path, first); err != nil || !won {
		t.Fatalf("first publish: won=%v err=%v", won, err)
	}
	if won, err := publishSubmitRecord(path, second); err != nil || won {
		t.Fatalf("second publish: won=%v err=%v, want won=false and no error", won, err)
	}
	got, _, err := loadSubmitRecord(path, []byte{0xab})
	if err != nil || got != first {
		t.Fatalf("the record is %+v (err %v), want the first one %+v", got, err, first)
	}
}

func TestARecordOfAnotherSaltIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.submit-x.json")
	if _, err := publishSubmitRecord(path, submitRecord{Salt: "ab", SpecHash: "01"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadSubmitRecord(path, []byte{0xcd}); err == nil || !strings.Contains(err.Error(), "another salt") {
		t.Fatalf("a record read under another salt: got %v", err)
	}
}

// The record sits beside the wallet, and its name never holds the salt.
func TestTheSubmitRecordIsBesideTheWalletAndHidesTheSalt(t *testing.T) {
	wallet := filepath.Join("/some/folder", "wallet.key")
	salt := []byte{0x12, 0x34, 0x56}
	path := submitRecordPath(wallet, salt)
	if filepath.Dir(path) != "/some/folder" {
		t.Fatalf("the record is at %s, not beside the wallet", path)
	}
	if strings.Contains(filepath.Base(path), "123456") {
		t.Fatalf("the salt shows in the name %s", path)
	}
}

func TestAMissingSubmitRecordIsNotAnError(t *testing.T) {
	_, found, err := loadSubmitRecord(filepath.Join(t.TempDir(), "nothing.json"), []byte{1})
	if err != nil || found {
		t.Fatalf("missing record: found=%v err=%v, want found=false and no error", found, err)
	}
}

// Four cases of the check, and a read error that is not "absent" refuses.
func TestTheRerunWithoutTheImageKeyIsChecked(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present.json")
	if err := os.WriteFile(present, []byte(`{"salt":"ab","spec_hash":"01","image_signature":"c2ln"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(dir, "absent.json")
	if err := refuseRerunWithoutImageKey(absent, false); err != nil {
		t.Fatalf("no record, no key: %v", err)
	}
	if err := refuseRerunWithoutImageKey(present, false); !errors.Is(err, errSubmitSpecChanged) {
		t.Fatalf("a record, no key: got %v, want errSubmitSpecChanged", err)
	}
	if err := refuseRerunWithoutImageKey(present, true); err != nil {
		t.Fatalf("a record with the key goes on: %v", err)
	}
	if err := refuseRerunWithoutImageKey(absent, true); err != nil {
		t.Fatalf("no record with the key goes on: %v", err)
	}
	logsOnly := filepath.Join(dir, "logs-only.json")
	if err := os.WriteFile(logsOnly, []byte(`{"salt":"ab","spec_hash":"01"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refuseRerunWithoutImageKey(logsOnly, false); err != nil {
		t.Fatalf("a record of a --logs submit with no image signature goes on: %v", err)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refuseRerunWithoutImageKey(broken, false); err == nil {
		t.Fatal("a record that does not parse must refuse")
	}
	notAFolder := filepath.Join(present, "under-a-file.json")
	if err := refuseRerunWithoutImageKey(notAFolder, false); err == nil {
		t.Fatal("a read error other than absent must refuse, not go on to pay")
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
