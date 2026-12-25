package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/networkvalidator"
)

// Only the route's own answer (405 with an Allow that names PUT) lets a submit pay. Every other status refuses.
func TestOnlyTheRoutesOwnAnswerLetsASubmitPay(t *testing.T) {
	cases := []struct {
		name   string
		status int
		allow  string
		pass   bool
	}{
		{"the route", http.StatusMethodNotAllowed, "GET, PUT", true},
		{"a 405 without PUT", http.StatusMethodNotAllowed, "GET", false},
		{"a 405 without Allow", http.StatusMethodNotAllowed, "", false},
		{"no route", http.StatusNotFound, "", false},
		{"an older mailbox that reads the path as a lease id", http.StatusBadRequest, "", false},
		{"a success", http.StatusOK, "GET, PUT", false},
		{"a redirect", http.StatusFound, "", false},
		{"a login", http.StatusUnauthorized, "", false},
		{"forbidden", http.StatusForbidden, "", false},
		{"a proxy down", http.StatusBadGateway, "", false},
		{"unavailable", http.StatusServiceUnavailable, "", false},
		{"a server error", http.StatusInternalServerError, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c.allow != "" {
					w.Header().Set("Allow", c.allow)
				}
				w.WriteHeader(c.status)
			}))
			defer srv.Close()
			box, err := networkvalidator.ParseMailbox(srv.URL, true)
			if err != nil {
				t.Fatal(err)
			}
			err = probeLogGrantRoute(box)
			if c.pass && err != nil {
				t.Fatalf("the route's answer was refused: %v", err)
			}
			if !c.pass && err == nil {
				t.Fatalf("status %d (Allow %q) let the submit pay", c.status, c.allow)
			}
		})
	}
}
