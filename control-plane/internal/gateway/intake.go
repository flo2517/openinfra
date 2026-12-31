package gateway

// The declaration intake (ADR-069 §2, G1). A tenant posts its signed declaration to
// the gateway; the intake decodes it, reads one finalized head, runs the caller and
// the join at that head, and answers with a status code only. It never echoes the
// declaration or the caller's reasons, and it logs nothing from the request.
//
// The intake owns its listener: Listen binds loopback only, and Serve checks the
// address the listener actually has (not the text it was given). Nothing starts it
// yet; the gateway is off by default.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	// maxIntakeBody bounds a declaration: the fields are small and the composite
	// signature is the largest part.
	maxIntakeBody = 16 << 10
	// maxIntakeInFlight bounds the requests that read the chain at once. A full
	// intake answers 503 at once instead of queueing more chain reads.
	maxIntakeInFlight = 8
	intakeReadTimeout = 5 * time.Second
	intakeReqTimeout  = 10 * time.Second
	intakeIdleTimeout = 30 * time.Second
)

// ErrIntakeNotLoopback is returned for an intake address or listener that is not loopback.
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

// HeadReader returns the finalized head as the hash the RPC layer names, and its
// number. The intake reads it once per request.
type HeadReader func(context.Context) (hash string, number uint64, err error)

// Intake serves POST /v1/ingress for one gateway.
type Intake struct {
	// refusals limits the refusal lines: one per reason and minute, then a count (CF23).
	refusals *refusalLog
	caller   *IngressCaller
	declared *Declared
	head     HeadReader
	slots    chan struct{}
	handler  http.Handler
	// maxConns bounds the connections held at once.
	maxConns int

	// highest is the highest finalized block number the intake has decided at. A head
	// below it is refused, so the intake never goes back (GC3c).
	headMu  sync.Mutex
	highest uint64
}

// NewIntake returns an intake for one caller.
func NewIntake(caller *IngressCaller, declared *Declared, head HeadReader) (*Intake, error) {
	if caller == nil || declared == nil || head == nil {
		return nil, errors.New("intake needs a caller, a join and a head reader")
	}
	in := &Intake{caller: caller, declared: declared, head: head, slots: make(chan struct{}, maxIntakeInFlight), maxConns: intakeMaxConns, refusals: newRefusalLog(nil)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/ingress", in.serve)
	in.handler = mux
	return in, nil
}

// Handler returns the HTTP handler, for tests. Serve is the entry point.
func (in *Intake) Handler() http.Handler { return in.handler }

// Listen binds an address the intake accepts: loopback only, by IP literal.
func (in *Intake) Listen(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, ErrIntakeNotLoopback
	}
	return net.Listen("tcp", addr)
}

// Serve serves the intake on ln until ctx ends. It refuses a listener whose own
// address is not loopback, and sets the server's timeouts.
func (in *Intake) Serve(ctx context.Context, ln net.Listener) error {
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		return ErrIntakeNotLoopback
	}
	srv := &http.Server{
		Handler:           in.handler,
		ReadHeaderTimeout: intakeReadTimeout,
		ReadTimeout:       intakeReadTimeout,
		WriteTimeout:      intakeReqTimeout,
		IdleTimeout:       intakeIdleTimeout,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	// One request a connection: an idle connection would keep a place that others wait for.
	srv.SetKeepAlivesEnabled(false)
	err := srv.Serve(limitConnections(ln, in.maxConns))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (in *Intake) serve(w http.ResponseWriter, r *http.Request) {
	// GI5: the body is read before a place is taken, so a slow client holds no place
	// while it sends. The read is bounded by the server's read timeout.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxIntakeBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case in.slots <- struct{}{}:
		defer func() { <-in.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	d, err := decodeDeclaration(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), intakeReqTimeout)
	defer cancel()
	// One finalized head for the whole decision: the lease read and the join
	// both see this block (GI3).
	hash, number, err := in.head(ctx)
	if err != nil || !in.advance(number) {
		// A head that cannot be read, or one below a head already used, decides nothing.
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx = WithFinalizedHead(ctx, hash)
	dec, err := in.declared.Decide(ctx, in.caller, d, number)
	switch {
	case errors.Is(err, ErrIngressDecision):
		// GI4: a chain read that failed is not a refusal of the declaration.
		w.WriteHeader(http.StatusServiceUnavailable)
	case err != nil:
		in.refusals.Logf(dec.Reason, "gateway: intake refused a declaration for lease %d: %s", d.Lease, dec.Reason)
		w.WriteHeader(http.StatusConflict)
	case dec.Open:
		w.WriteHeader(http.StatusNoContent)
	default:
		// Accepted and recorded, but not open (withdrawal, expiry, or a closed lease).
		w.WriteHeader(http.StatusAccepted)
	}
}

// advance records number as the head in use if it is not below the highest one seen.
func (in *Intake) advance(number uint64) bool {
	in.headMu.Lock()
	defer in.headMu.Unlock()
	if number < in.highest {
		return false
	}
	in.highest = number
	return true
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
	if _, err := dec.Token(); err != io.EOF {
		return IngressDeclaration{}, errors.New("data after the declaration")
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
