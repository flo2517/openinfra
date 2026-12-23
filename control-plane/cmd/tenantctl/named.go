package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/openinfra/network/pkg/tenantobjects"
)

// namePagesPerRun is as many pages as a node serves in a minute.
const namePagesPerRun = 10

// listNames prints, node by node, what an Agent wrote under this storage key's
// write grants (ADR-068 Amendment 2).
func listNames(ctx context.Context, store *tenantobjects.Store, nodes []tenantobjects.NodeAddress,
	prefix, startAfter string, stdout, stderr io.Writer) error {
	var failures []error
	for _, node := range nodes {
		fmt.Fprintf(stdout, "%s\n", node)
		after := startAfter
		for range namePagesPerRun {
			page, err := store.ListNamed(ctx, node, prefix, after)
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", node, err))
				break
			}
			for _, object := range page.Objects {
				state := "held"
				if !object.Held {
					state = "deleted"
				}
				fmt.Fprintf(stdout, "  %d\t%d\t%s\t%q\n", object.Height, object.Size, state, object.Name)
				after = object.Name
			}
			if !page.More {
				after = ""
				break
			}
		}
		if after != startAfter && after != "" {
			fmt.Fprintf(stderr, "tenantctl: %s has more names: run again in a minute with --start-after %q\n", node, after)
		}
	}
	return errors.Join(failures...)
}

// removeNames deletes the bytes of the named objects on every node given.
func removeNames(ctx context.Context, store *tenantobjects.Store, nodes []tenantobjects.NodeAddress,
	names []string, stdout io.Writer) error {
	var failures []error
	for _, node := range nodes {
		deleted, err := store.DeleteNamed(ctx, node, names)
		for _, name := range deleted {
			fmt.Fprintf(stdout, "%s: deleted %q\n", node, name)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", node, err))
		}
	}
	return errors.Join(failures...)
}
