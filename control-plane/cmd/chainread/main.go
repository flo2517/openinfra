// Command chainread prints what the Control Plane's own readers see at the finalized head, for the
// upgrade rehearsal: chainread <rpc> <account-hex>[,...] <lease-id>[,...] <round>. Test tool.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c, err := blockchainbridge.NewRPCClient(os.Args[1], http.DefaultClient)
	must(err)
	out := map[string]any{}
	head, err := c.FinalizedHead(ctx)
	must(err)
	version, err := c.RuntimeVersionAt(ctx, head)
	must(err)
	out["version"] = fmt.Sprintf("%d/%d", version.SpecVersion, version.TransactionVersion)
	providers, err := c.FinalizedProviderAccounts(ctx)
	must(err)
	out["providers"] = len(providers)
	live, _, err := c.FinalizedLiveProviders(ctx)
	must(err)
	liveOut := map[string]any{}
	for account, p := range live {
		liveOut[hex.EncodeToString(account[:])] = []any{p.Status, hex.EncodeToString(p.Key[:])}
	}
	out["live"] = liveOut
	round, err := strconv.ParseUint(os.Args[4], 10, 64)
	must(err)
	accounts := map[string]any{}
	for _, text := range strings.Split(os.Args[2], ",") {
		raw, err := hex.DecodeString(text)
		must(err)
		a := [32]byte(raw)
		row := map[string]any{}
		offer, found, err := c.FinalizedOffer(ctx, a, head)
		must(err)
		if found {
			row["offer"] = fmt.Sprintf("%+v", offer)
		}
		validator, found, err := c.FinalizedValidatorRecord(ctx, a)
		must(err)
		if found {
			row["validator"] = fmt.Sprintf("%+v", validator)
		}
		first, admitted, err := c.FinalizedGovernanceMembership(ctx, a)
		must(err)
		row["member"] = []any{first, admitted}
		for d := blockchainbridge.ScoreDimension(0); d < 6; d++ {
			result, found, err := c.FinalizedRoundResult(ctx, a, round, d)
			must(err)
			if found {
				row[fmt.Sprintf("round %d", d)] = fmt.Sprintf("%+v", result)
			}
		}
		vector, found, err := c.LatestReputationVector(ctx, a)
		must(err)
		if found {
			row["reputation"] = fmt.Sprintf("%+v", vector)
		}
		points, err := c.LatestProviderRewardPoints(ctx, a)
		must(err)
		row["points"] = points
		accounts[text] = row
	}
	out["accounts"] = accounts
	leases := map[string]any{}
	for _, text := range strings.Split(os.Args[3], ",") {
		id, err := strconv.ParseUint(text, 10, 64)
		must(err)
		lease, err := c.LeaseAtFinalizedHead(ctx, id)
		must(err)
		leases[text] = []any{lease.State, hex.EncodeToString(lease.Provider[:]), len(lease.ProviderKeys)}
	}
	out["leases"] = leases
	seed, err := c.FinalizedRoundSeed(ctx, round)
	must(err)
	out["seed"] = seed != nil
	validators, err := c.LatestActiveNetworkValidators(ctx)
	must(err)
	out["validators"] = len(validators)
	// By name: only a build that has #1129 can read it.
	if history := reflect.ValueOf(c).MethodByName("FinalizedGovernanceHistory"); history.IsValid() {
		result := history.Call([]reflect.Value{reflect.ValueOf(ctx)})
		if refused, ok := result[1].Interface().(error); ok {
			out["history"] = "refused: " + refused.Error()
		} else {
			out["history"] = result[0].Interface()
		}
	}
	encoded, err := json.MarshalIndent(out, "", " ")
	must(err)
	fmt.Println(string(encoded))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL", err)
		os.Exit(1)
	}
}
