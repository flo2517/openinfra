package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/ownname"
)

// maxOwnStatusBody bounds a status request: a composite key and signature in hex is about 10 KB.
const maxOwnStatusBody = 32 << 10

// OwnStatusRequest is a signed question from the account that owns a name: what does the gateway
// do with this lease of this name? The key is the signer's full composite key.
type OwnStatusRequest struct {
	Name      string `json:"name"`
	Lease     uint64 `json:"lease"`
	Genesis   string `json:"genesis"`
	Gateway   string `json:"gateway"`
	IssuedAt  int64  `json:"issued_at"`
	Key       string `json:"key"`
	Signature string `json:"signature"`
}

// OwnStatusAnswer says, for one lease, whether the name is open, waiting, or closed, and why.
type OwnStatusAnswer struct {
	Name   string `json:"name"`
	Lease  uint64 `json:"lease"`
	State  string `json:"state"` // "open", "waiting" or "closed"
	Reason string `json:"reason"`
}

// status answers a signed status request (POST /v2/status). Only the account that holds the lease
// gets an answer, and only with its present key: the same checks as a declaration, minus the
// lookups, so asking costs no DNS query.
func (in *OwnIntake) status(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOwnStatusBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	var req OwnStatusRequest
	if err := json.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	genesis, gatewayAcc, err := decodeStatusAccounts(req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if genesis != in.cfg.OwnGenesis || gatewayAcc != in.cfg.Gateway {
		w.WriteHeader(http.StatusConflict)
		return
	}
	key, err := hex.DecodeString(req.Key)
	if err != nil || len(key) != compositesig.Composite65.PublicKeySize() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	sig, err := hex.DecodeString(req.Signature)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	issued := time.Unix(req.IssuedAt, 0)
	if d := in.now().Sub(issued); d > ownname.StatusWindow || d < -ownname.StatusWindow {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	msg, err := ownname.StatusMessage(req.Name, req.Lease, genesis, gatewayAcc, req.IssuedAt)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := compositesig.Verify(key, ownname.StatusContext, msg, sig); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if code := in.reads.take(key, in.now()); code != 0 {
		w.WriteHeader(code)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), intakeReqTimeout)
	defer cancel()
	hash, number, err := in.cfg.Head(ctx)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx = WithFinalizedHead(ctx, hash)
	facts, found, err := in.cfg.Leases.LeaseFacts(ctx, req.Lease)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !found {
		w.WriteHeader(http.StatusConflict)
		return
	}
	// The signer must be the account's present key, read at the same head. The account id
	// itself is not compared: after a rotation it is the retired key.
	if in.cfg.PresentKey == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	present, err := in.cfg.PresentKey(ctx, facts.Consumer)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !bytes.Equal(key[:32], present[:]) {
		w.WriteHeader(http.StatusForbidden) // a retired key is not the account's present key
		return
	}
	answer := in.statusOf(req.Name, req.Lease, facts.Active, number)
	out, err := json.Marshal(answer)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// statusOf reads what the gateway keeps for one lease of one name.
func (in *OwnIntake) statusOf(name string, lease uint64, active bool, number uint64) OwnStatusAnswer {
	ans := OwnStatusAnswer{Name: name, Lease: lease}
	in.mu.Lock()
	cur, ok := in.decls[dkey(name, lease)]
	in.mu.Unlock()
	switch {
	case !active:
		ans.State, ans.Reason = "closed", "the lease is not live on chain"
	case !ok:
		ans.State, ans.Reason = "closed", "nothing kept: withdrawn, ended, refused, or the string is not seen yet"
	case cur.Expiry <= number:
		ans.State, ans.Reason = "closed", "the declaration has expired"
	case cur.State.Routed == cur.H && !in.Verified(name, lease):
		ans.State, ans.Reason = "waiting", "open from before this start: it is served once a check in this run agrees on it"
	case cur.State.Routed == cur.H && in.cfg.Served != nil && !in.cfg.Served(lease):
		ans.State, ans.Reason = "waiting", "open, but the gateway does not route its lease now: the record, the probe or the expiry check is not passing"
	case cur.State.Routed == cur.H:
		ans.State, ans.Reason = "open", "the name is served through this lease"
	case cur.KeyChanged != 0:
		ans.State, ans.Reason = "waiting", "the present key changed: declare again with the new key"
	default:
		ans.State, ans.Reason = "waiting", "not open yet: the string is not seen at the resolvers, or the lease's record is not there"
	}
	return ans
}

func decodeStatusAccounts(req OwnStatusRequest) (genesis, gateway [32]byte, err error) {
	if genesis, err = decodeHex32(req.Genesis); err != nil {
		return
	}
	gateway, err = decodeHex32(req.Gateway)
	return
}

func decodeHex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, errors.New("want 32 bytes of hex")
	}
	copy(out[:], b)
	return out, nil
}
