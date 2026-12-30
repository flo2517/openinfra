package networkvalidator

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfra/network/internal/mailbox"
)

// TestAValidatorReadsWhatTheRealMailboxHoldsForTheAgentsKey runs the mailbox's own
// handler (not a fake) and the validator's reader against each other: a record
// published under the Agent's key is read back under the same key the chain gives.
// It separates "the record never reached the mailbox" from "the validator asked
// for it wrongly" (review of run 51259776797, where every validator lookup got 404).
func TestAValidatorReadsWhatTheRealMailboxHoldsForTheAgentsKey(t *testing.T) {
	signer := rrKey(7)
	account := accountOf(signer)
	now := uint64(time.Now().Unix())

	srv := mailbox.NewServer(nil, nil, nil)
	store := srv.EnableEndpointRecords(rrGenesis)
	if err := store.RefreshProviders(func() (mailbox.ProviderList, error) {
		return mailbox.ProviderList{Entries: map[[32]byte]mailbox.ProviderEntry{account: {Present: account, Status: mailbox.ProviderStatusActive}}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	box := httptest.NewServer(srv.Handler())
	t.Cleanup(box.Close)

	wire := rrRecord(signer, rrGenesis, now, "203.0.113.9:28091")
	put, err := http.NewRequest(http.MethodPut, box.URL+"/endpoint-records/"+hex.EncodeToString(account[:]), bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT: the mailbox answered %d, want 204", resp.StatusCode)
	}

	reader := readerAt(t, now, box.URL)
	endpoint, source := reader.Endpoint(context.Background(), account, true)
	if source != SourceRecord {
		t.Fatalf("validator read source %v, want SourceRecord (endpoint %+v)", source, endpoint)
	}
}
