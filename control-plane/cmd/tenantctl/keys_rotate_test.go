package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

// A wallet key that is not in force is done: the account acts with another key now.
func TestRotationDecisionFollowsTheKeyInForce(t *testing.T) {
	wallet := [32]byte{1}
	other := [32]byte{2}
	now := time.Unix(1_800_000_000, 0)
	if got := decideRotation(wallet, other, nil, now); got != actionDone {
		t.Fatalf("a retired wallet key must be done, got %v", got)
	}
	if got := decideRotation(wallet, wallet, nil, now); got != actionRotate {
		t.Fatalf("the key in force with nothing pending must rotate, got %v", got)
	}
	recent := &rotationMarker{SubmittedAt: now.Unix() - 60}
	if got := decideRotation(wallet, wallet, recent, now); got != actionWait {
		t.Fatalf("a rotation submitted a minute ago must be waited for, not sent again, got %v", got)
	}
	old := &rotationMarker{SubmittedAt: now.Unix() - rotationDeadlineSeconds - 1}
	if got := decideRotation(wallet, wallet, old, now); got != actionRotate {
		t.Fatalf("a rotation whose deadline has passed can be sent again, got %v", got)
	}
}

// The cost the owner sees names the burn, the float, and that the burn is provisional.
func TestCostTextNamesTheBurnAndTheFloat(t *testing.T) {
	text := rotationCostText(500)
	for _, want := range []string{"free balance now: 500", "burns 10", "up to 250", "provisional"} {
		if !strings.Contains(text, want) {
			t.Fatalf("cost text lacks %q:\n%s", want, text)
		}
	}
}

// The new key is used only when the keystore reads back as the seed that was written.
func TestNewKeystoreMustReadBackAsWritten(t *testing.T) {
	want := bytes.Repeat([]byte{5}, 32)
	same := func(string) ([]byte, error) { return append([]byte{}, want...), nil }
	if err := verifyNewKeystore("x", want, same); err != nil {
		t.Fatalf("a keystore that reads back must pass: %v", err)
	}
	other := func(string) ([]byte, error) { return bytes.Repeat([]byte{6}, 32), nil }
	if err := verifyNewKeystore("x", want, other); err == nil {
		t.Fatal("a keystore that reads back as another key must refuse")
	}
	broken := func(string) ([]byte, error) { return nil, errors.New("wrong passphrase") }
	if err := verifyNewKeystore("x", want, broken); err == nil {
		t.Fatal("a keystore that does not open must refuse")
	}
}

// Only a typed "yes" confirms; an empty or closed input does not.
func TestRotationNeedsTheWordYes(t *testing.T) {
	var out bytes.Buffer
	if !confirm(bufio.NewReader(strings.NewReader("yes\n")), &out) {
		t.Fatal("yes must confirm")
	}
	if confirm(bufio.NewReader(strings.NewReader("no\n")), &out) {
		t.Fatal("no must not confirm")
	}
	if confirm(bufio.NewReader(strings.NewReader("")), &out) {
		t.Fatal("no input must not confirm")
	}
}

// The marker that stops a second paid rotation is written and read back next to the new keystore.
func TestRotationMarkerRoundTrips(t *testing.T) {
	dir := t.TempDir()
	newPath := filepath.Join(dir, "new.keystore")
	m, err := readRotationMarker(newPath)
	if err != nil || m != nil {
		t.Fatalf("no marker yet: got %v, %v", m, err)
	}
	want := rotationMarker{NewAccount: "ab", SubmittedAt: 1_800_000_000}
	if err := writeRotationMarker(newPath, want); err != nil {
		t.Fatal(err)
	}
	got, err := readRotationMarker(newPath)
	if err != nil || got == nil || *got != want {
		t.Fatalf("marker = %+v, %v; want %+v", got, err, want)
	}
}

// Missing flags are refused before anything is read or sent.
func TestKeysRotateRefusesMissingFlags(t *testing.T) {
	if err := runKeys([]string{"rotate"}); err == nil {
		t.Fatal("rotate without flags must refuse")
	}
	if err := runKeys([]string{"other"}); err == nil {
		t.Fatal("an unknown keys command must refuse")
	}
}

// The account of a key made by an earlier rotation is the one its record names, even after the chain has retired the
// key; a key with no record takes the chain's answer, and a key never rotated in is its own account.
func TestAccountOfAKeyComesFromItsRecordThenTheChain(t *testing.T) {
	walletKey := [32]byte{2}
	identity := [32]byte{1}
	record := &rotationMarker{NewAccount: "02", Identity: "01" + strings.Repeat("00", 31)}
	got, err := accountOf(walletKey, record, [32]byte{}, false)
	if err != nil || got != identity {
		t.Fatalf("a rotated key with a record acts for %x, want %x (err %v)", got, identity, err)
	}
	got, err = accountOf(walletKey, nil, identity, true)
	if err != nil || got != identity {
		t.Fatalf("with no record the chain's identity is used: got %x, err %v", got, err)
	}
	got, err = accountOf(walletKey, nil, [32]byte{}, false)
	if err != nil || got != walletKey {
		t.Fatalf("a key never rotated in is its own account: got %x, err %v", got, err)
	}
	bad := &rotationMarker{Identity: "zz"}
	if _, err := accountOf(walletKey, bad, [32]byte{}, false); err == nil {
		t.Fatal("a record that names no valid account must refuse")
	}
}

// A rotation to the key it is made from is refused before anything is sent.
func TestNewKeyMustNotBeTheCurrentKey(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	if err := refuseSameKey(a, a); err == nil {
		t.Fatal("the same key must be refused")
	}
	if err := refuseSameKey(a, b); err != nil {
		t.Fatalf("a different key must pass: %v", err)
	}
}

// rotationFakeChain keeps the rules the rotation meets on the chain: a key acts for its account, a rotated-in key acts for its
// identity, a retired key stops acting for it, and a rotation is refused unless its signer is the key in force.
type rotationFakeChain struct {
	genesis  [32]byte
	identity map[[32]byte][32]byte // key -> identity, for keys rotated in
	present  map[[32]byte][32]byte // identity -> key in force
	rotates  int
}

func (f *rotationFakeChain) Genesis(context.Context) ([32]byte, error) { return f.genesis, nil }

func (f *rotationFakeChain) IdentityOf(_ context.Context, key [32]byte) ([32]byte, bool, error) {
	id, ok := f.identity[key]
	return id, ok, nil
}

func (f *rotationFakeChain) PresentKey(_ context.Context, account [32]byte) ([32]byte, error) {
	if k, ok := f.present[account]; ok {
		return k, nil
	}
	return account, nil
}

func (f *rotationFakeChain) FreeBalance(context.Context, [32]byte) (uint64, error) { return 500, nil }

func (f *rotationFakeChain) Rotate(_ context.Context, genesis [32]byte, oldSeed, newSeed []byte) error {
	if genesis != f.genesis {
		return errors.New("the rotation names another chain")
	}
	signer, err := tenantclient.AccountFromSeed(oldSeed)
	if err != nil {
		return err
	}
	next, err := tenantclient.AccountFromSeed(newSeed)
	if err != nil {
		return err
	}
	identity, ok := f.identity[signer]
	if !ok {
		identity = signer
	}
	inForce, ok := f.present[identity]
	if !ok {
		inForce = identity
	}
	if inForce != signer {
		return errors.New("the chain refuses: the signer is not the key in force for its account")
	}
	f.present[identity] = next
	delete(f.identity, signer)
	f.identity[next] = identity
	f.rotates++
	return nil
}

// A customer rotates twice, reruns after each rotation, uses the old key, and meets a pending rotation and a same-key
// rotation. The fake chain sends nothing it does not accept.
func TestRotationCommandAcrossTwoRotations(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w0, n1, n2 := write("w0.seed", 0x10), write("n1.seed", 0x11), write("n2.seed", 0x12)
	keyOf := func(path string) [32]byte {
		seed, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		k, err := tenantclient.AccountFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k0 := keyOf(w0)
	chain := &rotationFakeChain{identity: map[[32]byte][32]byte{}, present: map[[32]byte][32]byte{}}
	run := func(wallet, newPath string) (string, error) {
		var out bytes.Buffer
		err := rotateWith(context.Background(), chain, keysRotateOptions{walletPath: wallet, newPath: newPath, yes: true,
			genesis: &genesisOptions{}}, bufio.NewReader(strings.NewReader("")), &out)
		return out.String(), err
	}
	expect := func(step string, out string, err error, want string, rotates int) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v\n%s", step, err, out)
		}
		if !strings.Contains(out, want) {
			t.Fatalf("%s: output lacks %q:\n%s", step, want, out)
		}
		if chain.rotates != rotates {
			t.Fatalf("%s: the chain got %d rotations, want %d", step, chain.rotates, rotates)
		}
	}

	out, err := run(w0, n1)
	expect("first rotation", out, err, "rotated:", 1)
	out, err = run(w0, n1)
	expect("rerun after the first", out, err, "already replaced", 1)

	out, err = run(n1, n2)
	expect("second rotation, from the first new key", out, err, "rotated:", 2)
	if chain.present[k0] != keyOf(n2) {
		t.Fatalf("after the second rotation the account acts with %x, want the third key %x", chain.present[k0], keyOf(n2))
	}
	out, err = run(n1, n2)
	expect("rerun after the second", out, err, "already replaced", 2)
	out, err = run(w0, n1)
	expect("the original key after two rotations", out, err, "already replaced", 2)

	// A rotation submitted a moment ago is waited for, not sent again.
	n3 := write("n3.seed", 0x13)
	n3key := keyOf(n3)
	pending := rotationMarker{NewAccount: hex.EncodeToString(n3key[:]), Identity: hex.EncodeToString(k0[:]), SubmittedAt: time.Now().Unix()}
	if err := writeRotationMarker(n3, pending); err != nil {
		t.Fatal(err)
	}
	out, err = run(n2, n3)
	expect("a pending rotation", out, err, "not sent again", 2)

	// Once its deadline has passed, a new rotation may be sent.
	pending.SubmittedAt = time.Now().Unix() - rotationDeadlineSeconds - 60
	if err := writeRotationMarker(n3, pending); err != nil {
		t.Fatal(err)
	}
	out, err = run(n2, n3)
	expect("the rotation after the deadline", out, err, "rotated:", 3)

	// A new key equal to the current one is refused, and nothing is sent.
	sameKey := write("n3-copy.seed", 0x13)
	out, err = run(n3, sameKey)
	if err == nil || !strings.Contains(err.Error(), "same as the current one") {
		t.Fatalf("a same-key rotation must be refused, got %v\n%s", err, out)
	}
	if chain.rotates != 3 {
		t.Fatalf("a refused same-key rotation was sent: rotations %d", chain.rotates)
	}
}

// A rotation waits while a queue send is pending. The override only lifts the refusal: the pending state is left as
// it was, and nothing is sent under its sequence (QG237).
func TestRotationWaitsForAPendingQueueSend(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w0, n1 := write("w0.seed", 0x50), write("n1.seed", 0x51)
	qid := "12" + strings.Repeat("34", 31)
	pending := []byte(`{"queue_id":"` + qid + `","sequence":5,"pending":{"sequence":5,"entry_hash":"00","ciphertext_hash":"00","request":"AA=="}}`)
	stateFile := w0 + ".queue-" + qid + ".state"
	if err := os.WriteFile(stateFile, pending, 0o600); err != nil {
		t.Fatal(err)
	}
	chain := &rotationFakeChain{identity: map[[32]byte][32]byte{}, present: map[[32]byte][32]byte{}}
	opts := keysRotateOptions{walletPath: w0, newPath: n1, yes: true, genesis: &genesisOptions{}}
	var out bytes.Buffer
	err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out)
	if err == nil || !strings.Contains(err.Error(), "queue send is pending") || !strings.Contains(err.Error(), "--abandon-pending") {
		t.Fatalf("a pending send must stop the rotation and name the option, got %v", err)
	}
	if chain.rotates != 0 {
		t.Fatalf("a refused rotation must send nothing: %d", chain.rotates)
	}
	opts.abandonPending = true
	if err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out); err != nil {
		t.Fatalf("with the override the rotation goes ahead: %v", err)
	}
	if chain.rotates != 1 {
		t.Fatalf("the override must rotate once: %d", chain.rotates)
	}
	if got, err := os.ReadFile(stateFile); err != nil || !bytes.Equal(got, pending) {
		t.Fatal("the override must change no state file: the pending entry stays as it was")
	}
}

// QG238: a damaged queue state file stops the rotation, and the refusal names the option. With the option, the
// damaged file is skipped and the rotation goes ahead.
func TestRotationAroundADamagedQueueStateFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w0, n1 := write("w0.seed", 0x52), write("n1.seed", 0x53)
	damaged := w0 + ".queue-" + strings.Repeat("56", 32) + ".state"
	if err := os.WriteFile(damaged, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	chain := &rotationFakeChain{identity: map[[32]byte][32]byte{}, present: map[[32]byte][32]byte{}}
	opts := keysRotateOptions{walletPath: w0, newPath: n1, yes: true, genesis: &genesisOptions{}}
	var out bytes.Buffer
	err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out)
	if err == nil || !strings.Contains(err.Error(), "--abandon-pending") {
		t.Fatalf("a damaged state file must stop the rotation and name the option, got %v", err)
	}
	if chain.rotates != 0 {
		t.Fatalf("a refused rotation must send nothing: %d", chain.rotates)
	}
	opts.abandonPending = true
	if err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out); err != nil {
		t.Fatalf("with the option, a damaged state file must not stop the rotation: %v", err)
	}
	if chain.rotates != 1 {
		t.Fatalf("the rotation must go ahead once: %d", chain.rotates)
	}
}

// QG231: a reader's record moves to the new keystore's name once the rotation is final, whole and unchanged; the old
// file is set aside, and the output names both paths and says a running reader must be stopped first.
func TestRotationMovesAReaderRecord(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w0, n1 := write("w0.seed", 0x54), write("n1.seed", 0x55)
	qid := strings.Repeat("78", 32)
	record := []byte(`{"queue_id":"` + qid + `","sequence":1,"entry_hash":"00"}`)
	oldRec := readerRecordName(w0, qid)
	if err := os.WriteFile(oldRec, record, 0o600); err != nil {
		t.Fatal(err)
	}
	chain := &rotationFakeChain{identity: map[[32]byte][32]byte{}, present: map[[32]byte][32]byte{}}
	opts := keysRotateOptions{walletPath: w0, newPath: n1, yes: true, genesis: &genesisOptions{}}
	var out bytes.Buffer
	if err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	got, err := os.ReadFile(readerRecordName(n1, qid))
	if err != nil || !bytes.Equal(got, record) {
		t.Fatalf("the new keystore's record must be the old one, whole and unchanged: %v", err)
	}
	if _, err := os.Stat(oldRec); !os.IsNotExist(err) {
		t.Fatalf("the old record must be set aside, not left live: %v", err)
	}
	if !strings.Contains(out.String(), oldRec) || !strings.Contains(out.String(), readerRecordName(n1, qid)) ||
		!strings.Contains(out.String(), "must be stopped first") {
		t.Fatalf("the output must name both paths and say a running reader must be stopped first:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "OTHER machines") {
		t.Fatalf("the output must always say that records on other machines are moved by hand:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "message key file") {
		t.Fatalf("the output must say the message key file is not replaced:\n%s", out.String())
	}
}

// QG231: a conflicting record at the new name refuses before the rotation, so nothing is rotated and neither file changes.
func TestRotationRefusesAConflictingReaderRecord(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w0, n1 := write("w0.seed", 0x56), write("n1.seed", 0x57)
	qid := strings.Repeat("9a", 32)
	oldRec, newRec := readerRecordName(w0, qid), readerRecordName(n1, qid)
	if err := os.WriteFile(oldRec, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newRec, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	chain := &rotationFakeChain{identity: map[[32]byte][32]byte{}, present: map[[32]byte][32]byte{}}
	opts := keysRotateOptions{walletPath: w0, newPath: n1, yes: true, genesis: &genesisOptions{}}
	var out bytes.Buffer
	err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out)
	if err == nil || !strings.Contains(err.Error(), newRec) {
		t.Fatalf("a conflicting record must refuse and name the file, got %v", err)
	}
	if chain.rotates != 0 {
		t.Fatalf("a refused rotation must send nothing: %d", chain.rotates)
	}
	if a, _ := os.ReadFile(oldRec); string(a) != "old" {
		t.Fatal("the old record must not change")
	}
	if b, _ := os.ReadFile(newRec); string(b) != "other" {
		t.Fatal("the existing record must not be overwritten")
	}
}

// QG231: a move that was interrupted is finished by a rerun, which does the move too (the already-replaced answer), and
// an identical record at the new name is not a conflict. A record with other bytes is never overwritten.
func TestRerunFinishesAnInterruptedReaderMove(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w0, n1 := write("w0.seed", 0x58), write("n1.seed", 0x59)
	qid := strings.Repeat("bc", 32)
	oldRec, newRec := readerRecordName(w0, qid), readerRecordName(n1, qid)
	record := []byte("record bytes")
	if err := os.WriteFile(oldRec, record, 0o600); err != nil {
		t.Fatal(err)
	}
	chain := &rotationFakeChain{identity: map[[32]byte][32]byte{}, present: map[[32]byte][32]byte{}}
	opts := keysRotateOptions{walletPath: w0, newPath: n1, yes: true, genesis: &genesisOptions{}}
	var out bytes.Buffer
	if err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	// Simulate a move that stopped after the copy and before the old file was set aside: the old record is back.
	if err := os.WriteFile(oldRec, record, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if !strings.Contains(out.String(), "already replaced") {
		t.Fatalf("the rerun must take the already-replaced path:\n%s", out.String())
	}
	if _, err := os.Stat(oldRec); !os.IsNotExist(err) {
		t.Fatal("the rerun must finish the move: the old record is set aside")
	}
	if got, _ := os.ReadFile(newRec); !bytes.Equal(got, record) {
		t.Fatal("the new record must be unchanged")
	}
	// A different record at the new name is refused by the move itself, and nothing is overwritten.
	if err := os.WriteFile(oldRec, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newRec, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rotateWith(context.Background(), chain, opts, bufio.NewReader(strings.NewReader("")), &out); err == nil {
		t.Fatal("a different record at the new name must refuse the move")
	}
	if got, _ := os.ReadFile(newRec); string(got) != "kept" {
		t.Fatal("the existing record must not be overwritten")
	}
}

// QG243: a keystore a rotation made refuses a read with no record, naming the file; --first-read (firstRead) allows it,
// a record present allows it, and a keystore with no rotation marker is an ordinary first read.
func TestReadWithARotatedKeystoreNeedsItsRecord(t *testing.T) {
	dir := t.TempDir()
	wallet := filepath.Join(dir, "n1.seed")
	recPath := readerRecordName(wallet, strings.Repeat("de", 32))
	if err := requireRecordAfterRotation(wallet, recPath, false, nil); err != nil {
		t.Fatalf("a keystore with no rotation marker is a first read: %v", err)
	}
	if err := writeRotationMarker(wallet, rotationMarker{NewAccount: "00", Identity: "00", SubmittedAt: 1}); err != nil {
		t.Fatal(err)
	}
	err := requireRecordAfterRotation(wallet, recPath, false, nil)
	if err == nil || !strings.Contains(err.Error(), recPath) || !strings.Contains(err.Error(), "--first-read") {
		t.Fatalf("a rotated keystore with no record must refuse, naming the file and the option: %v", err)
	}
	if err := requireRecordAfterRotation(wallet, recPath, true, nil); err != nil {
		t.Fatalf("--first-read allows the first read: %v", err)
	}
	if err := os.WriteFile(recPath, []byte(`{"queue_id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := requireRecordAfterRotation(wallet, recPath, false, nil); err != nil {
		t.Fatalf("a record present allows the read: %v", err)
	}
}

// QG243: a record that names only its queue and producer holds nothing; any acknowledgement, delivery or quorum flag
// makes it hold something.
func TestAnEmptyRecordHoldsNothing(t *testing.T) {
	if !(consumerRecord{QueueID: "q", ProducerKey: "p"}).holdsNothing() {
		t.Fatal("a record with only its queue and producer holds nothing")
	}
	if (consumerRecord{QueueID: "q", ProducerKey: "p", AckedSequence: 1}).holdsNothing() {
		t.Fatal("an acknowledged record holds something")
	}
	if (consumerRecord{QueueID: "q", ProducerKey: "p", Quorum: true}).holdsNothing() {
		t.Fatal("a record with the quorum flag holds something")
	}
}

// QG245, QG247: with no rotation marker, the chain's answer decides. A key the chain says was rotated in is refused
// without a record; a chain that cannot answer refuses; an answer that it was not rotated lets the read go ahead. This
// test fails if the check never asks the chain: the first case would then pass.
func TestMissingRecordAsksTheChainWhenThereIsNoMarker(t *testing.T) {
	dir := t.TempDir()
	wallet := filepath.Join(dir, "copied.seed")
	recPath := readerRecordName(wallet, strings.Repeat("ef", 32))
	asked := 0
	rotated := func() (bool, error) { asked++; return true, nil }
	err := requireRecordAfterRotation(wallet, recPath, false, rotated)
	if err == nil || !strings.Contains(err.Error(), recPath) {
		t.Fatalf("the chain says the key was rotated in: the read must be refused, naming the file: %v", err)
	}
	if asked != 1 {
		t.Fatalf("the chain must be asked once before the read: asked %d times", asked)
	}
	unreadable := func() (bool, error) { return false, errors.New("chain down") }
	if err := requireRecordAfterRotation(wallet, recPath, false, unreadable); err == nil {
		t.Fatal("a chain that cannot answer must refuse the read")
	}
	notRotated := func() (bool, error) { return false, nil }
	if err := requireRecordAfterRotation(wallet, recPath, false, notRotated); err != nil {
		t.Fatalf("a key the chain says was not rotated in is an ordinary first read: %v", err)
	}
}

// The live rotation signs only for the genesis it is given: a node that names another chain at the signing gets nothing.
func TestLiveRotationSignsOnlyForTheCheckedChain(t *testing.T) {
	checked, other := [32]byte{1}, [32]byte{2}
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "state_getStorage": // no key was rotated here
		case "state_getRuntimeVersion":
			result = map[string]any{"specVersion": tenantclient.SupportedSpecVersion, "transactionVersion": tenantclient.SupportedTransactionVersion}
		case "chain_getHeader":
			result = map[string]any{"number": "0x10", "parentHash": hex.EncodeToString(other[:])}
		case "author_submitExtrinsic":
			sent.Add(1)
			result = "0x" + hex.EncodeToString(other[:])
		default:
			result = "0x" + hex.EncodeToString(other[:])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer srv.Close()
	rpc, err := blockchainbridge.NewRPCClient(srv.URL, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	err = liveRotationChain{rpc: rpc}.Rotate(context.Background(), checked, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if !errors.Is(err, blockchainbridge.ErrOtherChain) || sent.Load() != 0 {
		t.Fatalf("err = %v, sent = %d", err, sent.Load())
	}
}
