package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The three own-domain intake posts refuse a plain http address before any request is sent,
// and still reach a loopback address (the tests' gateway).
func TestOwnIntakePostsRefusePlainHTTPBeforeAnyRequest(t *testing.T) {
	posts := map[string]func(base string) (int, string, error){
		"declaration": func(base string) (int, string, error) { return postOwnDeclaration(base, []byte("sealed")) },
		"pair":        func(base string) (int, string, error) { return postOwnPair(base, []byte("pair")) },
		"status":      func(base string) (int, string, error) { return postOwnStatus(base, []byte("{}")) },
	}
	for name, post := range posts {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()

			// A plain http address with a name that is not loopback. Nothing may be sent.
			for _, base := range []string{
				"http://gateway.example",
				strings.Replace(srv.URL, "127.0.0.1", "127.0.0.1.example.com", 1),
			} {
				_, _, err := post(base)
				if err == nil || !strings.Contains(err.Error(), "must be https") {
					t.Fatalf("%s: plain http base %q: want the https refusal, got %v", name, base, err)
				}
			}
			if n := hits.Load(); n != 0 {
				t.Fatalf("%s: %d request(s) sent to a plain http address; want none", name, n)
			}

			// Loopback http is still allowed for the tests.
			code, _, err := post(srv.URL)
			if err != nil {
				t.Fatalf("%s: loopback base refused: %v", name, err)
			}
			if code != http.StatusNoContent || hits.Load() != 1 {
				t.Fatalf("%s: loopback base: code %d, hits %d; want 204 and one request", name, code, hits.Load())
			}
		})
	}
}
