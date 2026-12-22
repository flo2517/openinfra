package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
)

const agentFixture = "../../pkg/tenantobjects/testdata/agent-written"

// agentBatches reads the Agent's own fixture (the same files the store fetch leaves).
func agentBatches(t *testing.T) ([]observationbatch.Sealed, *hybridkem.PrivateKey, [32]byte, []byte, uint64) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(agentFixture, "keys.json"))
	if err != nil {
		t.Fatalf("read keys: %v", err)
	}
	var k struct {
		GenesisHex         string `json:"genesis_hex"`
		RecipientSeedHex   string `json:"recipient_seed_hex"`
		SignerPublicKeyHex string `json:"signer_public_key_hex"`
		LeaseID            uint64 `json:"lease_id"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatalf("parse keys: %v", err)
	}
	seed, _ := hex.DecodeString(k.RecipientSeedHex)
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	var genesis [32]byte
	gb, _ := hex.DecodeString(k.GenesisHex)
	copy(genesis[:], gb)
	signer, _ := hex.DecodeString(k.SignerPublicKeyHex)
	batches, err := readSealedBatches(agentFixture, k.LeaseID, observationbatch.StreamStdout)
	if err != nil {
		t.Fatal(err)
	}
	return batches, sk, genesis, signer, k.LeaseID
}

// readAndCheck is one tenant read: it reports the batches, then checks the progress file.
func readAndCheck(t *testing.T, progress string, batches []observationbatch.Sealed, sk *hybridkem.PrivateKey, genesis [32]byte, signer []byte, lease uint64) (error, string) {
	t.Helper()
	return readAndCheckWith(t, progress, batches, sk, genesis, signer, lease, false)
}

func readAndCheckWith(t *testing.T, progress string, batches []observationbatch.Sealed, sk *hybridkem.PrivateKey, genesis [32]byte, signer []byte, lease uint64, acceptLater bool) (error, string) {
	t.Helper()
	var records, report, alerts bytes.Buffer
	r, err := reportVerifiedLogs(&records, &report, sk, genesis, signer, batches, time.Now(), false)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	err = applyProgress(progress, genesis, lease, "stdout", r, acceptLater, &alerts)
	return err, alerts.String()
}

func TestProgressAdvancesAndAgreesOnARereadOfTheSameStream(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	if err, _ := readAndCheck(t, progress, batches, sk, genesis, signer, lease); err != nil {
		t.Fatalf("first read: %v", err)
	}
	file, err := readProgress(progress)
	if err != nil {
		t.Fatal(err)
	}
	p := findPoint(file, hex.EncodeToString(genesis[:]), lease, "stdout")
	if p == nil || p.LastSequence != 5 || p.FirstSequence != 0 {
		t.Fatalf("progress = %+v", file.Points)
	}
	if err, alerts := readAndCheck(t, progress, batches, sk, genesis, signer, lease); err != nil || alerts != "" {
		t.Fatalf("a re-read of the same stream must agree: %v %q", err, alerts)
	}
}

func TestProgressAlertsWhenTheStreamIsShorter(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	if err, _ := readAndCheck(t, progress, batches, sk, genesis, signer, lease); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(progress)
	err, alerts := readAndCheck(t, progress, batches[:2], sk, genesis, signer, lease)
	var exit exitCodeError
	if !errors.As(err, &exit) || exit.code != 5 {
		t.Fatalf("a shorter stream must exit 5, got %v", err)
	}
	if !strings.Contains(alerts, "the stream is shorter") {
		t.Fatalf("alert missing:\n%s", alerts)
	}
	after, _ := os.ReadFile(progress)
	if !bytes.Equal(before, after) {
		t.Fatal("an alert must leave the progress file unchanged")
	}
}

func TestProgressAlertsWhenTheStreamIsSealedDifferently(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	file := progressFile{Version: progressVersion, Points: []verifiedPoint{{
		GenesisHex:    hex.EncodeToString(genesis[:]),
		LeaseID:       lease,
		Stream:        "stdout",
		FirstSequence: 0,
		LastSequence:  5,
		LastLinkHex:   strings.Repeat("00", 32),
	}}}
	if err := writeProgress(progress, file); err != nil {
		t.Fatal(err)
	}
	err, alerts := readAndCheck(t, progress, batches, sk, genesis, signer, lease)
	if err == nil || !strings.Contains(alerts, "sealed differently") {
		t.Fatalf("a different link at the verified point must alert: %v\n%s", err, alerts)
	}
}

func TestProgressAlertsWhenTheStreamStartsLater(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	if err, _ := readAndCheck(t, progress, batches, sk, genesis, signer, lease); err != nil {
		t.Fatal(err)
	}
	err, alerts := readAndCheck(t, progress, batches[1:], sk, genesis, signer, lease)
	if err == nil || !strings.Contains(alerts, "starts at sequence 3, later than the 0") {
		t.Fatalf("a later start must alert: %v\n%s", err, alerts)
	}
}

// The remembered sequence must be in some verified batch. A read that starts after it
// has no batch that holds it, and that is an alert, not a silent pass.
func TestProgressAlertsWhenTheRememberedSequenceIsInNoBatch(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	file := progressFile{Version: progressVersion, Points: []verifiedPoint{{
		GenesisHex:    hex.EncodeToString(genesis[:]),
		LeaseID:       lease,
		Stream:        "stdout",
		FirstSequence: 0,
		LastSequence:  4,
		LastLinkHex:   strings.Repeat("00", 32),
	}}}
	if err := writeProgress(progress, file); err != nil {
		t.Fatal(err)
	}
	// Only the last batch (sequence 5): it reaches past 4, but holds no batch with 4.
	err, alerts := readAndCheck(t, progress, batches[2:], sk, genesis, signer, lease)
	if err == nil || !strings.Contains(alerts, "is not in any verified batch") {
		t.Fatalf("the remembered sequence must be found in a verified batch: %v\n%s", err, alerts)
	}
}

// Retention moves the start by design: with the option, a later start is accepted and
// becomes the new verified start, so the tenant does not need to delete the progress file.
func TestProgressAcceptsALaterStartOnlyWhenTheTenantAllows(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	if err, _ := readAndCheck(t, progress, batches, sk, genesis, signer, lease); err != nil {
		t.Fatal(err)
	}
	if err, _ := readAndCheckWith(t, progress, batches[1:], sk, genesis, signer, lease, true); err != nil {
		t.Fatalf("a later start with the option must be accepted: %v", err)
	}
	file, _ := readProgress(progress)
	if p := findPoint(file, hex.EncodeToString(genesis[:]), lease, "stdout"); p == nil || p.FirstSequence != 3 || p.LastSequence != 5 {
		t.Fatalf("the verified start must move to 3: %+v", file.Points)
	}
	// Shorter still alerts, even with the option.
	if err, alerts := readAndCheckWith(t, progress, batches[1:2], sk, genesis, signer, lease, true); err == nil || !strings.Contains(alerts, "shorter") {
		t.Fatalf("a shorter stream must alert even with the option: %v\n%s", err, alerts)
	}
}

// Retention that removed everything up to the remembered point is accepted with the option.
func TestProgressAcceptsRetentionThatRemovedTheRememberedRange(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	file := progressFile{Version: progressVersion, Points: []verifiedPoint{{
		GenesisHex:    hex.EncodeToString(genesis[:]),
		LeaseID:       lease,
		Stream:        "stdout",
		FirstSequence: 0,
		LastSequence:  4,
		LastLinkHex:   strings.Repeat("00", 32),
	}}}
	if err := writeProgress(progress, file); err != nil {
		t.Fatal(err)
	}
	if err, alerts := readAndCheckWith(t, progress, batches[2:], sk, genesis, signer, lease, true); err != nil {
		t.Fatalf("retention removed the remembered range; the option must accept it: %v\n%s", err, alerts)
	}
}

// With the option, a later start prints a line on stderr: the tenant sees the move.
func TestAcceptedLaterStartPrintsALine(t *testing.T) {
	batches, sk, genesis, signer, lease := agentBatches(t)
	progress := filepath.Join(t.TempDir(), "provider.pin.progress")
	if err, _ := readAndCheck(t, progress, batches, sk, genesis, signer, lease); err != nil {
		t.Fatal(err)
	}
	err, alerts := readAndCheckWith(t, progress, batches[1:], sk, genesis, signer, lease, true)
	if err != nil {
		t.Fatalf("accepted read: %v", err)
	}
	if strings.Contains(alerts, "ALERT:") || !strings.Contains(alerts, "accepted: the stream starts at sequence 3") {
		t.Fatalf("an accepted move is a line, not an alert:\n%s", alerts)
	}
}
