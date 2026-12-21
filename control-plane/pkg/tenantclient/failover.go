package tenantclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ADR-064 §4 lets tenants and tools take an ordered endpoint list instead of
// one address. For the tenant client the endpoints are chain JSON-RPC nodes:
// a tenant signs its own extrinsics, so any node can relay the same signed
// bytes and none of them holds anything the tenant must trust a Portal for.
//
// What failover does and does not do:
//
//   - It moves to the next endpoint only when an attempt FAILED to give an
//     answer: a transport error, a per-attempt timeout, or an HTTP 429/5xx.
//     A JSON-RPC error carried by an HTTP 200 is the node's answer (a stale
//     nonce, an unknown block, a rejected call) and is returned as is, never
//     retried elsewhere.
//   - Each endpoint is tried at most once per request, so the retry budget is
//     bounded by len(endpoints) and by each attempt's own timeout.
//   - The endpoint that last answered is tried first on the next request.
//     That keeps a sequence of dependent reads (finalized head, then storage
//     at that head) on one node. If the node dies between two reads of such a
//     pair, the second may reach a node that is behind and report an unknown
//     block; the caller sees that error and a rerun starts clean.
//   - Resubmitting a signed extrinsic to the next node after an ambiguous
//     failure is safe: the bytes, and so the hash, are the same, and
//     SignAndSubmit treats the pool's "already imported" answer as success,
//     after a failover or after any other resubmission of the same bytes.
//   - It adds no trust. A node can still withhold or lie about chain state
//     until the tenant reads through a light client (ADR-044 §1, ADR-063).

// MaxEndpoints bounds an endpoint list so a bad flag cannot fan out forever.
const MaxEndpoints = 8

// DefaultAttemptTimeout bounds one attempt against one endpoint.
const DefaultAttemptTimeout = 5 * time.Second

// ParseEndpoints splits a comma-separated endpoint list and validates each
// entry: http or https, a host, no credentials. Order is kept, duplicates are
// dropped.
func ParseEndpoints(raw string) ([]string, error) {
	var endpoints []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", trimmed, err)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, fmt.Errorf("endpoint %q must use http or https", trimmed)
		}
		if parsed.Host == "" || parsed.User != nil {
			return nil, fmt.Errorf("endpoint %q needs a host and must not contain credentials", trimmed)
		}
		if seen[parsed.String()] {
			continue
		}
		seen[parsed.String()] = true
		endpoints = append(endpoints, parsed.String())
	}
	if len(endpoints) == 0 {
		return nil, errors.New("at least one endpoint is required")
	}
	if len(endpoints) > MaxEndpoints {
		return nil, fmt.Errorf("at most %d endpoints are allowed, got %d", MaxEndpoints, len(endpoints))
	}
	return endpoints, nil
}

// FailoverTransport is an http.RoundTripper that sends a request addressed to
// the first endpoint to each endpoint in turn until one answers. Requests to
// any other URL (the mailbox PUTs ride the same http.Client) pass through
// untouched.
type FailoverTransport struct {
	base           http.RoundTripper
	endpoints      []*url.URL
	attemptTimeout time.Duration

	mu        sync.Mutex
	preferred int
}

// NewFailoverTransport builds the transport. endpoints are already-validated
// URLs (see ParseEndpoints); base nil means http.DefaultTransport.
func NewFailoverTransport(endpoints []string, base http.RoundTripper, attemptTimeout time.Duration) (*FailoverTransport, error) {
	if len(endpoints) == 0 || len(endpoints) > MaxEndpoints {
		return nil, fmt.Errorf("between 1 and %d endpoints are required, got %d", MaxEndpoints, len(endpoints))
	}
	if base == nil {
		base = http.DefaultTransport
	}
	if attemptTimeout <= 0 {
		attemptTimeout = DefaultAttemptTimeout
	}
	parsed := make([]*url.URL, len(endpoints))
	for i, endpoint := range endpoints {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", endpoint, err)
		}
		parsed[i] = u
	}
	return &FailoverTransport{base: base, endpoints: parsed, attemptTimeout: attemptTimeout}, nil
}

// RoundTrip implements http.RoundTripper.
func (t *FailoverTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.String() != t.endpoints[0].String() {
		return t.base.RoundTrip(request)
	}
	if request.Body != nil && request.GetBody == nil {
		return nil, errors.New("tenantclient: failover needs a replayable request body")
	}

	t.mu.Lock()
	start := t.preferred
	t.mu.Unlock()

	var lastErr error
	for offset := 0; offset < len(t.endpoints); offset++ {
		index := (start + offset) % len(t.endpoints)
		if err := request.Context().Err(); err != nil {
			return nil, err
		}
		response, err := t.attempt(request, t.endpoints[index])
		if err == nil && !retryableStatus(response.StatusCode) {
			t.mu.Lock()
			t.preferred = index
			t.mu.Unlock()
			return response, nil
		}
		if err == nil {
			lastErr = fmt.Errorf("%s answered HTTP %s", t.endpoints[index].Host, response.Status)
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
			_ = response.Body.Close()
		} else {
			lastErr = fmt.Errorf("%s: %w", t.endpoints[index].Host, err)
		}
	}
	return nil, fmt.Errorf("every endpoint failed (%d tried), last: %w", len(t.endpoints), lastErr)
}

func (t *FailoverTransport) attempt(request *http.Request, endpoint *url.URL) (*http.Response, error) {
	ctx, cancel := contextWithAttemptTimeout(request, t.attemptTimeout)
	clone := request.Clone(ctx)
	clone.URL = endpoint
	clone.Host = endpoint.Host
	if request.GetBody != nil {
		body, err := request.GetBody()
		if err != nil {
			cancel()
			return nil, err
		}
		clone.Body = body
	}
	response, err := t.base.RoundTrip(clone)
	if err != nil {
		cancel()
		return nil, err
	}
	// The attempt's timeout must outlive RoundTrip, because the caller reads
	// the body afterwards; cancel when the body is closed.
	response.Body = &cancelOnClose{ReadCloser: response.Body, cancel: cancel}
	return response, nil
}

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= 500
}

type cancelOnClose struct {
	io.ReadCloser
	cancel func()
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func contextWithAttemptTimeout(request *http.Request, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(request.Context(), timeout)
}

// NewFailoverClient builds a Client whose chain RPC calls fail over across
// endpoints (ADR-064 §4). With one endpoint it is NewClient.
func NewFailoverClient(endpoints []string, seed []byte, httpClient *http.Client) (*Client, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("tenantclient: at least one chain endpoint is required")
	}
	if len(endpoints) == 1 {
		return NewClient(endpoints[0], seed, httpClient)
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	transport, err := NewFailoverTransport(endpoints, httpClient.Transport, DefaultAttemptTimeout)
	if err != nil {
		return nil, err
	}
	wrapped := *httpClient
	wrapped.Transport = transport
	return NewClient(endpoints[0], seed, &wrapped)
}
