package networkvalidator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// dashboardNamingKey serves one agent endpoint answer that names pub as the provider's key.
func dashboardNamingKey(t *testing.T, pub ed25519.PublicKey) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"agent_endpoint": "https://127.0.0.1:9443",
			"public_key":     hex.EncodeToString(pub),
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func freshEd25519Key(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func liveWith(account [32]byte, key [32]byte, head uint64) blockchainbridge.LiveList {
	return blockchainbridge.LiveList{
		Head: head,
		Live: map[[32]byte]blockchainbridge.LiveProvider{account: {Key: key}},
	}
}

// A dashboard that names its own key is not dialed: the chain gives another key for the provider.
func TestDashboardKeyNotTheChainsIsNotDialed(t *testing.T) {
	chainKey := freshEd25519Key(t)
	dashboardKey := freshEd25519Key(t)
	resolver, err := NewEndpointResolver(dashboardNamingKey(t, dashboardKey).URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewChallengeClient(ChallengeClientConfig{Resolver: resolver})
	var account [32]byte
	copy(account[:], chainKey)
	client.SetSigningKeys(liveWith(account, account, 10))
	_, err = client.endpointFor(context.Background(), hex.EncodeToString(account[:]), &account, true)
	if err == nil || !strings.Contains(err.Error(), "not the one the chain gives it") {
		t.Fatalf("a dashboard key that is not the chain's must not be dialed, got %v", err)
	}
}

// After a rotation the chain gives the new key, and the dashboard that names it is dialed.
func TestDashboardKeyAfterRotationIsTheChainsKey(t *testing.T) {
	newChainKey := freshEd25519Key(t)
	resolver, err := NewEndpointResolver(dashboardNamingKey(t, newChainKey).URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewChallengeClient(ChallengeClientConfig{Resolver: resolver})
	var account, rotated [32]byte
	copy(account[:], freshEd25519Key(t))
	copy(rotated[:], newChainKey)
	client.SetSigningKeys(liveWith(account, rotated, 20))
	if _, err := client.endpointFor(context.Background(), hex.EncodeToString(account[:]), &account, true); err != nil {
		t.Fatalf("the chain's key after a rotation must be dialed: %v", err)
	}
}

// A dashboard that lags behind a rotation answers the old key: the provider is not attempted (an error, never a
// score), and nothing is dialed with the old key.
func TestLaggingDashboardAfterRotationIsAnErrorNotAScore(t *testing.T) {
	oldKey := freshEd25519Key(t)
	newChainKey := freshEd25519Key(t)
	resolver, err := NewEndpointResolver(dashboardNamingKey(t, oldKey).URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewChallengeClient(ChallengeClientConfig{Resolver: resolver})
	var account, rotated [32]byte
	copy(account[:], oldKey)
	copy(rotated[:], newChainKey)
	client.SetSigningKeys(liveWith(account, rotated, 20))
	_, err = client.endpointFor(context.Background(), hex.EncodeToString(account[:]), &account, true)
	if err == nil {
		t.Fatal("the old key after a rotation must not be dialed")
	}
	if errNoSignedRecord == err || errBadSignedEndpoint == err {
		t.Fatalf("a lagging dashboard must be an error that is not a scored failure, got %v", err)
	}
}

// Before any finalized key list is read, a dashboard answer cannot be checked and is not dialed.
func TestDashboardAnswerWithNoChainReadIsNotDialed(t *testing.T) {
	key := freshEd25519Key(t)
	resolver, err := NewEndpointResolver(dashboardNamingKey(t, key).URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewChallengeClient(ChallengeClientConfig{Resolver: resolver})
	var account [32]byte
	copy(account[:], key)
	if _, err := client.endpointFor(context.Background(), hex.EncodeToString(account[:]), &account, true); err == nil {
		t.Fatal("with no chain key read, the dashboard's answer must not be dialed")
	}
}

// A list at an older head does not replace the keys held.
func TestAnOlderKeyListIsNotTaken(t *testing.T) {
	keyA := freshEd25519Key(t)
	keyB := freshEd25519Key(t)
	resolver, err := NewEndpointResolver(dashboardNamingKey(t, keyB).URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewChallengeClient(ChallengeClientConfig{Resolver: resolver})
	var account, a, b [32]byte
	copy(account[:], keyA)
	copy(a[:], keyA)
	copy(b[:], keyB)
	client.SetSigningKeys(liveWith(account, b, 20))
	client.SetSigningKeys(liveWith(account, a, 5))
	if _, err := client.endpointFor(context.Background(), hex.EncodeToString(account[:]), &account, true); err != nil {
		t.Fatalf("the newer list's key must still be the one held: %v", err)
	}
}

// Without an account the provider id names its key: a dashboard answer with another key is refused.
func TestProviderIDNamesTheDashboardKeyWithoutAnAccount(t *testing.T) {
	key := freshEd25519Key(t)
	resolver, err := NewEndpointResolver(dashboardNamingKey(t, key).URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewChallengeClient(ChallengeClientConfig{Resolver: resolver})
	sum := sha256.Sum256(key)
	if _, err := client.endpointFor(context.Background(), hex.EncodeToString(sum[:]), nil, false); err != nil {
		t.Fatalf("the key that the provider id names must be dialed: %v", err)
	}
	other := sha256.Sum256(freshEd25519Key(t))
	if _, err := client.endpointFor(context.Background(), hex.EncodeToString(other[:]), nil, false); err == nil {
		t.Fatal("a dashboard key that the provider id does not name must not be dialed")
	}
}

// providerIDOfKey is the provider id of an Agent key: the hash of the key, in hex.
func providerIDOfKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}
