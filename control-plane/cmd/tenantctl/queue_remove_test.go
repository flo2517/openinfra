package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

type fakeQueueFunds struct {
	deposit, free uint64
	err           error
}

func (f fakeQueueFunds) QueueDeposit(context.Context) (uint64, error) { return f.deposit, f.err }
func (f fakeQueueFunds) FreeBalance(context.Context) (uint64, error)  { return f.free, nil }

func TestQueueCreateSaysWhatIsHeldBeforeItSigns(t *testing.T) {
	var out bytes.Buffer
	if err := showQueueDeposit(context.Background(), fakeQueueFunds{deposit: 10, free: 11}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10 units are held", "queue retire", "queue remove"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("%q is not said: %s", want, out.String())
		}
	}
	for name, funds := range map[string]fakeQueueFunds{
		"an account that would keep nothing": {deposit: 10, free: 10},
		"a deposit that can't be read":       {deposit: 10, free: 100, err: errors.New("no such constant")},
	} {
		out.Reset()
		if err := showQueueDeposit(context.Background(), funds, &out); err == nil || out.Len() != 0 {
			t.Fatalf("%s: err %v, said %q", name, err, out.String())
		}
	}
}

func TestAQueueIsRetiredThenRemoved(t *testing.T) {
	active := queueregistry.Record{Found: true, Version: 1}
	retired := queueregistry.Record{Found: true, Version: 1, Retired: true}
	for _, c := range []struct {
		command string
		record  queueregistry.Record
		ok      bool
	}{
		{"retire", active, true}, {"retire", retired, false}, {"retire", queueregistry.Record{}, false},
		{"remove", active, false}, {"remove", retired, true}, {"remove", queueregistry.Record{}, false},
	} {
		if err := queueCanEnd(c.command, c.record); (err == nil) != c.ok {
			t.Fatalf("%s %+v: %v", c.command, c.record, err)
		}
	}
}

// After a key change the queue still belongs to the account: the new key removes it for that account, and the replaced
// key signs nothing.
func TestAQueueIsRemovedForItsAccountAfterAKeyChange(t *testing.T) {
	chain := &groupChain{storage: map[string][]byte{}}
	answer := chain.handler(t)
	var submitted []string
	var key string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "author_submitExtrinsic") {
			submitted = append(submitted, string(body))
			chain.mu.Lock()
			delete(chain.storage, key)
			chain.mu.Unlock()
			var request struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(body, &request)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":"0x%s"}`, request.ID, strings.Repeat("11", 32))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		answer(w, r)
	}))
	defer server.Close()
	dir := t.TempDir()
	wallet := func(seed byte) (string, [32]byte) {
		path := filepath.Join(dir, string('a'+rune(seed))+".key")
		if err := os.WriteFile(path, bytes.Repeat([]byte{seed}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		account, _ := tenantclient.AccountFromSeed(bytes.Repeat([]byte{seed}, 32))
		return path, account
	}
	firstWallet, account := wallet(7)
	secondWallet, second := wallet(8)
	queueID := bytes.Repeat([]byte{9}, 32)
	idHash := tenantclient.QueueIDHash(account, queueID)
	key = "0x" + hex.EncodeToString(queueregistry.StorageKey(queueregistry.DefaultPallet, account, idHash))
	chain.storage[key] = append(make([]byte, 32), 1, 0, 0, 0, 1)
	chain.storage[blockchainbridge.DoubleMapStorageKey("QueueRegistry", "QueueDeposits", account[:], idHash[:])] = binary.LittleEndian.AppendUint64(nil, 10)
	chain.storage[blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", second[:])] = account[:]
	chain.storage[blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:])] = second[:]

	remove := func(wallet string) (string, error) {
		var out bytes.Buffer
		err := runQueue([]string{"remove", "--wallet", wallet, "--chain", server.URL, "--queue-id-hex", hex.EncodeToString(queueID), "--wait-secs", "1"}, &out)
		return out.String(), err
	}
	if _, err := remove(firstWallet); err == nil || len(submitted) != 0 {
		t.Fatalf("the replaced key: %v, %d submitted", err, len(submitted))
	}
	out, err := remove(secondWallet)
	if err != nil || !strings.Contains(out, "10 units held for this queue come back to 0x"+hex.EncodeToString(account[:])) {
		t.Fatalf("the key in force: %v\n%s", err, out)
	}
	call := blockchainbridge.ActAsCall(account, tenantclient.EncodeQueueRemoveCall(idHash))
	if len(submitted) != 1 || !strings.Contains(submitted[0], hex.EncodeToString(call)) {
		t.Fatalf("the call does not act for the queue's account: %q", submitted)
	}
}
