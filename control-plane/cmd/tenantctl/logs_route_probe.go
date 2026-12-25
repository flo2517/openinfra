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
	// Only the route's own answer goes on: a 405 that names PUT in Allow. Every other status refuses, with the
	// status in the message: a 404 (no route), a 400 (an older mailbox reads the path as a lease id), a proxy's
	// 502 or 503, a login or a redirect. A 405 without PUT is a proxy that forbids POST everywhere.
	if resp.StatusCode == http.StatusMethodNotAllowed && allowsPUT(resp.Header.Get("Allow")) {
		return nil
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("the mailbox %s has no log-grant route (it answers 404): start it with --log-grants, or the logs cannot be written", box)
	}
	return fmt.Errorf("the mailbox %s did not answer as the log-grant route does (status %d, Allow %q): the grant could not be written after payment", box, resp.StatusCode, resp.Header.Get("Allow"))
}

// allowsPUT reports whether an Allow header names PUT among its methods.
func allowsPUT(allow string) bool {
	for _, method := range strings.Split(allow, ",") {
		if strings.EqualFold(strings.TrimSpace(method), http.MethodPut) {
			return true
		}
	}
	return false
}
