package faucet

import (
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
)

// maxBodyBytes caps the request body. A grant needs one short JSON object.
const maxBodyBytes = 1 << 10

type grantRequest struct {
	Address string `json:"address"`
}

type grantResponse struct {
	Granted uint64 `json:"granted"`
}

// Handler serves POST with a JSON body {"address": "<64 hex digits>"}.
// The body must be declared as application/json: another website can make a
// visitor's browser post plain text here, but not JSON without this server's
// consent, which it never gives.
// It answers 200 with a confirmed grant, 400 for a bad request, 415 for a body
// that is not declared as JSON, 429 when the daily quota is used up, 502 when
// the transfer was not sent, 503 when an earlier transfer is still running, and
// 504 when the transfer could not be confirmed (the quota stays charged).
func Handler(f *Faucet) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
			http.Error(w, "the Content-Type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var req grantRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "body must be JSON with an address field", http.StatusBadRequest)
			return
		}
		dest, err := ParseAddress(req.Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		granted, err := f.Grant(r.Context(), dest)
		switch {
		case err == nil:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(grantResponse{Granted: granted})
		case errors.Is(err, ErrQuotaExceeded), errors.Is(err, ErrGlobalQuotaExceeded):
			http.Error(w, err.Error(), http.StatusTooManyRequests)
		case errors.Is(err, ErrBusy):
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		case errors.Is(err, ErrUnconfirmed):
			slog.Warn("faucet: transfer not confirmed", "error", err)
			http.Error(w, "the transfer could not be confirmed, check the balance before asking again", http.StatusGatewayTimeout)
		default:
			slog.Warn("faucet: request failed", "error", err)
			http.Error(w, "the transfer failed, try again later", http.StatusBadGateway)
		}
	})
}
