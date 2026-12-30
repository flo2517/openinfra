//go:build !e2e_no_signer_precheck

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/signerstatement"
	"github.com/openinfra/network/pkg/tenantclient"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// The chain chooses the provider of a lease. One the customer did not name is checked by its own key and
// its own statement: it passes when it enforces, and is refused when it does not.
func TestTheProviderTheChainChoseIsCheckedToo(t *testing.T) {
	genesis := [32]byte{7}
	now := uint64(time.Now().Unix())
	statements, stored := map[string][]byte{}, map[string]string{}
	provider := func(id byte, enforces bool) [32]byte {
		key, err := compositesig.GenerateKey(compositesig.Composite65)
		if err != nil {
			t.Fatal(err)
		}
		account := [32]byte{id}
		wire, err := signerstatement.Encode(key, signerstatement.Statement{Genesis: genesis, Account: account,
			PolicyVersion: signerstatement.PolicyVersion, Issued: now - 60, Expires: now + 600, Enforces: enforces})
		if err != nil {
			t.Fatal(err)
		}
		ed25519 := hex.EncodeToString(key.PublicKey()[:32])
		statements["/signer-statements/"+ed25519] = wire
		stored[blockchainbridge.MapStorageKey("ProviderRegistry", "Providers", account[:])] = "0x" + hex.EncodeToString(account[:]) + ed25519 + "01"
		return account
	}
	named, another, notEnforcing := provider(1, true), provider(2, true), provider(3, false)

	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wire, ok := statements[r.URL.Path]; ok {
			_, _ = w.Write(wire)
			return
		}
		http.NotFound(w, r)
	}))
	defer mailbox.Close()
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.Unmarshal(raw, &q)
		result := "null"
		switch q.Method {
		case "chain_getFinalizedHead":
			result = `"0x` + strings.Repeat("22", 32) + `"`
		case "state_getStorage":
			if value, ok := stored[fmt.Sprint(q.Params[0])]; ok {
				result = `"` + value + `"`
			}
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":%s}`, q.ID, result)
	}))
	defer chain.Close()
	client, err := tenantclient.NewClient(chain.URL, make([]byte, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	image, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	signer := tenantclient.TenantSignerKeyID(image.PublicKey())
	signatures := []*agentv1.ImageSignature{{PublisherPublicKey: image.PublicKey()}}
	read := func(account [32]byte) (func(context.Context, [32]byte) error, error) {
		_, check, err := signerPolicyFromFlags(context.Background(), client, genesis, "any", hex.EncodeToString(signer[:]),
			hex.EncodeToString(account[:]), mailbox.URL, signatures)
		return check, err
	}

	if _, err := read(notEnforcing); !errors.Is(err, tenantclient.ErrNotEnforcing) {
		t.Fatalf("a named provider that says no: %v", err)
	}
	check, err := read(named)
	if err != nil {
		t.Fatal(err)
	}
	for _, ok := range [][32]byte{named, another} {
		if err := check(context.Background(), ok); err != nil {
			t.Fatalf("provider %x enforces: %v", ok[:1], err)
		}
	}
	for _, bad := range [][32]byte{notEnforcing, {4}} {
		if err := check(context.Background(), bad); !errors.Is(err, tenantclient.ErrNotEnforcing) {
			t.Fatalf("provider %x is not shown to enforce: %v", bad[:1], err)
		}
	}
}
