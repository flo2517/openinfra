package main

// `tenantctl object repair --all`: what a tenant leaves running so that lost
// copies are restored without them (pkg/tenantobjects Sweeper). It runs only
// where the tenant starts it, with the tenant's own keys.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/openinfra/network/pkg/tenantobjects"
)

const (
	defaultRepairGrace = 24 * time.Hour
	// minRepairEvery keeps a mistyped duration from hammering the nodes.
	minRepairEvery = time.Minute
)

// checkRepairFlags holds `repair` to one object, or to --all and its flags.
func checkRepairFlags(flags *flag.FlagSet, f objectFlags) error {
	given := map[string]bool{}
	flags.Visit(func(set *flag.Flag) { given[set.Name] = true })
	if !f.all {
		for _, name := range []string{"every", "grace", "bucket", "wallet"} {
			if given[name] {
				return fmt.Errorf("--%s goes with `repair --all`", name)
			}
		}
		if f.name == "" {
			return errors.New("missing required flag: --name (or --all)")
		}
		return nil
	}
	switch {
	case f.name != "":
		return errors.New("--all and --name exclude each other")
	case given["every"] && f.every < minRepairEvery:
		return fmt.Errorf("--every is at least %s", minRepairEvery)
	case given["grace"] && (f.every == 0 || f.grace < 0):
		return errors.New("--grace is a duration that goes with --every")
	case (f.bucket == "") != (f.wallet == ""):
		return errors.New("--bucket and --wallet go together: a repaired bucket is published again")
	}
	return nil
}

// repairAll makes one pass over the index, or one every --every until ctx ends.
// With --bucket, a pass that moved copies publishes the list again, unless it
// already held changes the tenant had not published.
func repairAll(ctx context.Context, store *tenantobjects.Store, chain tenantobjects.Chain,
	nodes []tenantobjects.NodeAddress, f objectFlags, stdout, stderr io.Writer) error {
	sweeper := &tenantobjects.Sweeper{Store: store, Nodes: nodes}
	if f.every > 0 {
		sweeper.Grace = f.grace
	}
	// publishDue is a publication a failed attempt still owes.
	publishDue := false
	for {
		publishable := false
		if f.bucket != "" {
			state, err := store.Status()
			if err != nil {
				return err
			}
			if !state.Published || state.Name != f.bucket {
				return fmt.Errorf("this index is not the published bucket %q: `object publish` it first", f.bucket)
			}
			publishable = publishDue || !state.Unpublished
		}
		report, err := sweeper.Pass(ctx)
		repaired, waiting, failed := printSweep(report, stdout, stderr)
		if ctx.Err() != nil {
			return nil // Stopped by the tenant.
		}
		if err != nil {
			fmt.Fprintf(stderr, "tenantctl: the pass did not finish: %v\n", err)
		} else {
			fmt.Fprintf(stdout, "%d object(s) checked: %d repaired, %d waiting, %d not repaired\n",
				report.Checked, repaired, waiting, failed)
		}

		var publishErr error
		if f.bucket != "" && (repaired > 0 || publishDue) {
			switch {
			case !publishable:
				fmt.Fprintf(stderr, "tenantctl: bucket %q had unpublished changes before this pass: `object publish` records them and the repair\n", f.bucket)
			default:
				result, err := store.Publish(ctx, chain, f.bucket, nodes)
				publishDue, publishErr = err != nil, err
				if err != nil {
					fmt.Fprintf(stderr, "tenantctl: publishing %q: %v\n", f.bucket, err)
				} else {
					fmt.Fprintf(stdout, "published %q again: sequence %d\n", f.bucket, result.Sequence)
				}
			}
		}

		if f.every == 0 {
			if err == nil && failed > 0 {
				err = fmt.Errorf("%d object(s) are still short of copies", failed)
			}
			return errors.Join(err, publishErr)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(f.every):
		}
	}
}

// printSweep says what a pass did, and counts it.
func printSweep(report tenantobjects.SweepReport, stdout, stderr io.Writer) (repaired, waiting, failed int) {
	for _, result := range report.Short {
		for _, failure := range result.Failures {
			fmt.Fprintf(stderr, "tenantctl: warning: %q: node: %v\n", result.Name, failure)
		}
		switch result.Action {
		case tenantobjects.SweepRepaired:
			repaired++
			fmt.Fprintf(stdout, "repaired\t%q\t%d copies answered before\n", result.Name, result.Answering)
		case tenantobjects.SweepWaiting:
			waiting++
			fmt.Fprintf(stdout, "waiting\t%q\t%d copies answer; copied again in %s if it stays so\n",
				result.Name, result.Answering, result.Remaining.Round(time.Second))
		case tenantobjects.SweepFailed:
			failed++
			fmt.Fprintf(stdout, "NOT REPAIRED\t%q\t%v\n", result.Name, result.Err)
		}
	}
	return repaired, waiting, failed
}
