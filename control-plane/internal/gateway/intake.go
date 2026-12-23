package gateway

// The declaration intake (ADR-069 §2, G1). A tenant posts its signed declaration to
// the gateway; the intake decodes it, runs the caller and the join, and answers with
// a status code only. It never echoes the declaration or the caller's reasons, and it
// logs nothing from the request. The listener is loopback only: a non-loopback
// address is refused in code, until Florian decides otherwise.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// maxIntakeBody bounds a declaration: the fields are small and the composite
// signature is the largest part.
const maxIntakeBody = 16 << 10

// ErrIntakeNotLoopback is returned for an intake address that is not loopback.
var ErrIntakeNotLoopback = errors.New("the declaration intake listens on loopback only")

// declarationJSON is the wire form. Byte fields are hex.
type declarationJSON struct {
	Label        string `json:"label"`
	Suffix       string `json:"suffix"`
	Lease        uint64 `json:"lease"`
	Port         uint16 `json:"port"`
	Genesis      string `json:"genesis"`
	Account      string `json:"account"`
	Gateway      string `json:"gateway"`
	Revision     uint64 `json:"revision"`
	Expiry       uint64 `json:"expiry"`
	CompositeKey string `json:"composite_key"`
	Signature    string `json:"signature"`
}

// Intake serves POST /v1/ingress for one gateway.
type Intake struct {
	caller   *IngressCaller
	declared *Declared
	head     func(context.Context) (uint64, error)
	handler  http.Handler
}

// NewIntake returns an intake for one caller. head reads the finalized head number.
func NewIntake(addr string, caller *IngressCaller, declared *Declared, head func(context.Context) (uint64, error)) (*Intake, error) {
	if caller == nil || declared == nil || head == nil {
		return nil, errors.New("intake needs a caller, a join and a head reader")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, ErrIntakeNotLoopback
	}
	in := &Intake{caller: caller, declared: declared, head: head}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/ingress", in.serve)
	in.handler = mux
	return in, nil
}

// Handler returns the HTTP handler. The caller serves it on a loopback listener.
func (in *Intake) Handler() http.Handler { return in.handler }

func (in *Intake) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxIntakeBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	d, err := decodeDeclaration(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	head, err := in.head(ctx)
	if err != nil {
		// A head that cannot be read decides nothing: fail closed, and say so.
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	dec, err := in.declared.Decide(ctx, in.caller, d, head)
	switch {
	case err != nil:
		w.WriteHeader(http.StatusConflict)
	case dec.Open:
		w.WriteHeader(http.StatusNoContent)
	default:
		// Accepted and recorded, but not open (withdrawal, expiry, or a closed lease).
		w.WriteHeader(http.StatusAccepted)
	}
}

// decodeDeclaration reads the wire form and checks the byte lengths of the fixed
// fields before the caller sees them. The signature check is the caller's.
func decodeDeclaration(body []byte) (IngressDeclaration, error) {
	var j declarationJSON
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return IngressDeclaration{}, err
	}
	var d IngressDeclaration
	suffix, err := hex.DecodeString(j.Suffix)
	if err != nil || len(suffix) != suffixLen {
		return IngressDeclaration{}, errors.New("suffix")
	}
	copy(d.Suffix[:], suffix)
	if d.Genesis, err = hex32(j.Genesis); err != nil {
		return IngressDeclaration{}, err
	}
	if d.Account, err = hex32(j.Account); err != nil {
		return IngressDeclaration{}, err
	}
	if d.Gateway, err = hex32(j.Gateway); err != nil {
		return IngressDeclaration{}, err
	}
	if d.CompositeKey, err = hex.DecodeString(j.CompositeKey); err != nil {
		return IngressDeclaration{}, err
	}
	if d.Signature, err = hex.DecodeString(j.Signature); err != nil {
		return IngressDeclaration{}, err
	}
	d.Label = j.Label
	d.Lease = j.Lease
	d.Port = j.Port
	d.Revision = j.Revision
	d.Expiry = j.Expiry
	return d, nil
}

func hex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, errors.New("hex32")
	}
	copy(out[:], b)
	return out, nil
}
