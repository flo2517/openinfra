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
	// republishSpacing bounds the fees a command left running can pay.
	republishSpacing = 6 * time.Hour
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
// With --bucket, passes that moved copies publish the list again, unless it
// holds changes the tenant has not published.
func repairAll(ctx context.Context, store *tenantobjects.Store, chain tenantobjects.Chain,
	nodes []tenantobjects.NodeAddress, f objectFlags, stdout, stderr io.Writer) error {
	sweeper := &tenantobjects.Sweeper{Store: store, Nodes: nodes}
	if f.every > 0 {
		sweeper.Grace = f.grace
	}
	var republication *tenantobjects.Republication
	if f.bucket != "" {
		republication = &tenantobjects.Republication{Store: store, Chain: chain, Name: f.bucket, Nodes: nodes}
		if f.every > 0 {
			republication.Spacing = republishSpacing
		}
	}
	for {
		if republication != nil {
			if err := republication.Begin(); err != nil {
				return err
			}
		}
		report, err := sweeper.Pass(ctx)
		repaired, waiting, failed := printSweep(report, stdout, stderr)
		if ctx.Err() != nil {
			break // Stopped by the tenant.
		}
		if err != nil {
			fmt.Fprintf(stderr, "tenantctl: the pass did not finish: %v\n", err)
		} else {
			fmt.Fprintf(stdout, "%d object(s) checked: %d repaired, %d waiting, %d not repaired\n",
				report.Checked, repaired, waiting, failed)
		}

		var publishErr error
		if republication != nil {
			result, wait, err := republication.End(ctx, report)
			switch {
			case errors.Is(err, tenantobjects.ErrUnpublishedChanges):
				fmt.Fprintf(stderr, "tenantctl: bucket %q has unpublished changes: `object publish` records them and the repair\n", f.bucket)
			case err != nil:
				publishErr = err
				fmt.Fprintf(stderr, "tenantctl: publishing %q: %v\n", f.bucket, err)
			case result != nil:
				fmt.Fprintf(stdout, "published %q again: sequence %d\n", f.bucket, result.Sequence)
			case wait > 0:
				fmt.Fprintf(stdout, "%q is published again in %s\n", f.bucket, wait.Round(time.Minute))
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
		case <-time.After(f.every):
			continue
		}
		break
	}
	if republication != nil && republication.Owed() {
		fmt.Fprintf(stderr, "tenantctl: repairs are not published yet: `object publish` %q\n", f.bucket)
	}
	return nil
}

// printSweep says what a pass did, and counts it.
func printSweep(report tenantobjects.SweepReport, stdout, stderr io.Writer) (repaired, waiting, failed int) {
	for _, account := range report.Aside {
		fmt.Fprintf(stderr, "tenantctl: warning: node %x, in %d passes, no longer had copies written to it or said it had lost copies it then served whole: until the command starts again, nothing more is sent to it and its copies are not counted\n",
			account, tenantobjects.AsideAfter)
	}
	for _, move := range report.Moved {
		fmt.Fprintf(stdout, "moved\t%q\t%s -> %s\n", move.Name, move.From, move.To)
	}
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
			fmt.Fprintf(stdout, "waiting\t%q\t%d copies answer; repair in %s if it stays so\n",
				result.Name, result.Answering, result.Remaining.Round(time.Second))
		case tenantobjects.SweepIntact:
			fmt.Fprintf(stdout, "intact\t%q\tevery copy read whole, nothing written\n", result.Name)
			for _, holder := range result.Doubted {
				fmt.Fprintf(stderr, "tenantctl: warning: %q: %s said its copy was gone or damaged and then served it whole\n", result.Name, holder)
			}
		case tenantobjects.SweepFailed:
			failed++
			fmt.Fprintf(stdout, "NOT REPAIRED\t%q\t%v\n", result.Name, result.Err)
		}
	}
	return repaired, waiting, failed
}
