package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openinfra/network/internal/networkvalidator"
)

// probeLogGrantRoute asks a mailbox whether it serves the log-grant route, before anything is paid. A mailbox
// that serves it answers a POST (which the route does not take) with 405; one that does not answers 404 for the
// whole path. The POST changes nothing on either.
func probeLogGrantRoute(box networkvalidator.Mailbox) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := strings.TrimSuffix(box.String(), "/") + "/envelopes/0/log-grant"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, nil)
	if err != nil {
		return fmt.Errorf("the mailbox %s cannot be asked for its log-grant route: %w", box, err)
	}
	resp, err := box.HTTPClient().Do(req)
	if err != nil {
		return fmt.Errorf("the mailbox %s did not answer the log-grant check: %w", box, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("the mailbox %s has no log-grant route (it answers 404): start it with --log-grants, or the logs cannot be written", box)
	}
	return nil
}
