package networkvalidator

import (
	"context"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// K6 E2E check (suite 89): the validator, with the dashboard fallback off, reads
// a real Agent's signed record from a live mailbox (the Control Plane stopped) and
// resolves the account to the address the Agent advertised, in host:port form.
// Runs only when E2E_K6_MAILBOX, E2E_K6_ACCOUNT, E2E_K6_EXPECT_ENDPOINT and
// E2E_CHAIN_RPC are set (the suite sets them); otherwise skipped.
func TestK6RecordReaderAgainstALiveMailbox(t *testing.T) {
	mailboxURL := os.Getenv("E2E_K6_MAILBOX")
	accountHex := os.Getenv("E2E_K6_ACCOUNT")
	expect := os.Getenv("E2E_K6_EXPECT_ENDPOINT")
	chainRPC := os.Getenv("E2E_CHAIN_RPC")
	if mailboxURL == "" || accountHex == "" || expect == "" || chainRPC == "" {
		t.Skip("the K6 suite sets E2E_K6_MAILBOX, E2E_K6_ACCOUNT, E2E_K6_EXPECT_ENDPOINT and E2E_CHAIN_RPC")
	}
	accountBytes, err := hex.DecodeString(accountHex)
	if err != nil || len(accountBytes) != 32 {
		t.Fatalf("E2E_K6_ACCOUNT must be 32 bytes of hex, got %q", accountHex)
	}
	var account [32]byte
	copy(account[:], accountBytes)

	chain, err := blockchainbridge.NewRPCClient(chainRPC, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	genesisHex, err := chain.BlockHash(ctx, 0)
	if err != nil {
		t.Fatalf("read genesis: %v", err)
	}
	genesisBytes, err := hex.DecodeString(strings.TrimPrefix(genesisHex, "0x"))
	if err != nil || len(genesisBytes) != 32 {
		t.Fatalf("genesis %q is not 32 bytes", genesisHex)
	}
	var genesis [32]byte
	copy(genesis[:], genesisBytes)

	// The live list reads the same chain, so the account is Verified or Active.
	live, skipped, err := chain.FinalizedLiveProviders(ctx)
	if err != nil {
		t.Fatalf("the batched live-provider read failed against the node: %v", err)
	}
	t.Logf("live providers: %d, keys skipped as undecodable: %d", len(live), skipped)
	if _, ok := live[account]; !ok {
		t.Fatalf("the account is not Verified or Active on the chain")
	}

	mailbox, err := ParseMailbox(mailboxURL, false)
	if err != nil {
		t.Fatal(err)
	}
	reader := NewRecordReader([]Mailbox{mailbox}, genesis, true) // the dev option: the local Agent is on loopback
	bundle, err := os.ReadFile(os.Getenv("E2E_K6_MAILBOX_CA"))
	if err != nil {
		t.Fatalf("read E2E_K6_MAILBOX_CA: %v", err)
	}
	if err := reader.TrustMailboxCAs(bundle); err != nil {
		t.Fatal(err)
	}
	endpoint, source := reader.Endpoint(ctx, account, true)
	if source != SourceRecord {
		t.Fatalf("the reader must hold the Agent's signed record, got source %v", source)
	}
	if got := endpoint.Host + ":" + strconv.Itoa(int(endpoint.Port)); got != expect {
		t.Fatalf("the signed record's address must be the advertised %q, got %q", expect, got)
	}
	t.Logf("signed record: %s (declared %d/%d Mbps)", got(endpoint), endpoint.DeclaredIngressMbps, endpoint.DeclaredEgressMbps)

	// The fallback is off in the suite: the endpoint above came from the record alone.
	client := NewChallengeClient(ChallengeClientConfig{Records: reader, NoDashboardFallback: true, AllowPrivateEndpoints: true})
	resolved, err := client.endpointFor(ctx, providerIDHex(account), &account, true)
	if err != nil || resolved.Host != endpoint.Host {
		t.Fatalf("the validator's own lookup must use the record: %v %+v", err, resolved)
	}
}

func got(e AgentEndpoint) string { return e.Host + ":" + strconv.Itoa(int(e.Port)) }
