package neutron

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"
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

// writeKeyConflict answers a key that was used for another request of the same kind.
func writeKeyConflict(w http.ResponseWriter, kind string) {
	osauth.WriteError(w, http.StatusConflict, "Conflict", "Idempotency-Key was already used for another "+kind+"; send a new key for a changed request")
}
