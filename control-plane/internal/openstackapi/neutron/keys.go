package neutron

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/openstackapi/createkey"
	"github.com/openinfra/network/internal/openstackapi/osauth"
)

// idempotencyKey returns the request's Idempotency-Key as a canonical UUID, or "" when none is sent (ADR-087). ok is
// false after a 400 has been written for a key that is not a UUID.
func idempotencyKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if raw == "" {
		return "", true
	}
	parsed, err := uuid.Parse(raw)
	if err != nil {
		osauth.WriteError(w, http.StatusBadRequest, "Bad Request", "Idempotency-Key must be a UUID")
		return "", false
	}
	return parsed.String(), true
}

// requestHash hashes the fields a keyed create compares. Ids minted per call are not part of it.
func requestHash(fields any) (string, error) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// writeKeyRefusal answers a key that cannot name this create, and reports whether it did: a key used for another
// request of the same kind, or one whose resource has been deleted since.
func writeKeyRefusal(w http.ResponseWriter, err error, kind string) bool {
	switch {
	case errors.Is(err, createkey.ErrConflict):
		osauth.WriteError(w, http.StatusConflict, "Conflict", "Idempotency-Key was already used for another "+kind+"; send a new key for a changed request")
	case errors.Is(err, createkey.ErrSpent):
		osauth.WriteError(w, http.StatusConflict, "Conflict", "the "+kind+" made with this Idempotency-Key was deleted; send a new key for a new one")
	default:
		return false
	}
	return true
}
