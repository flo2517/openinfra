package ingressrelay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"github.com/openinfra/network/internal/challengeframe"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Line is one lease's entry in the table the Agent gives the relay (Amendment 5, section 9a).
// The relay reads neither the chain nor the registry: the Agent fills the line and removes it
// when any of these changes.
type Line struct {
	Lease         uint64
	HostPort      string // the address as published, byte for byte: P
	Container     string // host:port of the container on the workload bridge
	ContainerID   string
	ContainerPort uint16 // C, the port the tenant declared
	Genesis       [32]byte
	Provider      [32]byte
	Gateway       [32]byte
	GatewayKey    ed25519.PublicKey // the gateway's transport key at the Agent's finalized head
	Digest        [32]byte          // the declaration's digest
	// Expires is the declaration's not_after in Unix seconds (LH25). 0 means none. The relay
	// refuses a line at or after it, and the Agent removes the line when the lease ends.
	Expires int64
}

// Limits are the relay's bounds (Amendment 5, section 7).
type Limits struct {
	PerLease        int           // connections for one lease, all gateways
	PerGatewayLease int           // connections one gateway may hold in one lease
	PerAgent        int           // connections in total
	Pending         int           // openings not yet verified, per published port
	PendingPrefix   int           // openings not yet verified, per published port and address prefix (IPv6 /64, IPv4 address)
	OpeningTimeout  time.Duration // an opening must finish in this long
	Idle            time.Duration
	MaxAge          time.Duration
	CheckTimeout    time.Duration // the Agent's container check (section 9b)
	DialTimeout     time.Duration

	// Challenges (ADR-069 challenge framing, Proposed amendment): the frame must arrive in ChallengeTimeout, the
	// Agent's answer in ChallengeAnswerTimeout, and answers are limited per source, per gateway and
	// in total over ChallengeWindow.
	ChallengeTimeout       time.Duration
	ChallengeAnswerTimeout time.Duration
	ChallengePerSource     int
	ChallengePerGateway    int
	ChallengeTotal         int
	ChallengeWindow        time.Duration
	// Statements (ADR-069, statement-wire.md): the key statement is larger than an answer, so its
	// budgets are stricter. The window is ChallengeWindow.
	StatementPerSource  int
	StatementPerGateway int
	StatementTotal      int
}

// DefaultLimits are the values of the amendment.
func DefaultLimits() Limits {
	return Limits{
		PerLease: 64, PerGatewayLease: 16, PerAgent: 256,
		Pending: 32, PendingPrefix: 4,
		OpeningTimeout: 5 * time.Second, Idle: 60 * time.Second, MaxAge: 15 * time.Minute,
		CheckTimeout: time.Second, DialTimeout: 5 * time.Second,
		ChallengeTimeout: 2 * time.Second, ChallengeAnswerTimeout: 3 * time.Second,
		ChallengePerSource: 60, ChallengePerGateway: 60, ChallengeTotal: 600, ChallengeWindow: time.Minute,
		StatementPerSource: 10, StatementPerGateway: 10, StatementTotal: 60,
	}
}

// Checker asks the Agent whether a lease is still the container it names, running at that address
// (section 9b). The Agent answers from Docker at that moment. An error or a timeout is a no.
type Checker interface {
	Check(ctx context.Context, lease uint64, containerID, containerAddr string) (bool, error)
}

// Relay accepts openings on P and passes verified connections to containers.
type Relay struct {
	lim        Limits
	checker    Checker
	challenges *challengeLimiter
	statements *challengeLimiter
	// lost is set when the Agent's link ends: the relay then accepts nothing until a new
	// relay is started (LH25).
	lost   bool
	lostCh chan struct{} // closed when the Agent's link ends (LH34)

	mu      sync.Mutex
	entries map[lineKey]*entry
	total   int
	// Openings not yet verified are counted per published port: one lease's callers take no place of another's.
	pending  map[int]int
	prefixes map[portPrefix]int
}

// portPrefix is one address prefix on one published port.
type portPrefix struct {
	port   int
	prefix string
}

// lineKey names a line: one per lease and gateway (LH31). A lease may have up to four lines.
type lineKey struct {
	lease   uint64
	gateway [32]byte
}

type entry struct {
	line  Line
	conns map[*conn]struct{}
	perGW map[[32]byte]int
	timer *time.Timer // closes the line's connections at its expiry (LH25)
}

type conn struct {
	lease   uint64
	gateway [32]byte
	key     lineKey
	// entry is the line the opening was made against; admission refuses a line that was replaced (LH32).
	entry   *entry
	client  net.Conn
	backend net.Conn
	once    sync.Once
}

func (c *conn) close() {
	c.once.Do(func() {
		c.client.Close()
		if c.backend != nil {
			c.backend.Close()
		}
	})
}

// New makes a relay with the given limits and container checker.
func New(lim Limits, checker Checker) *Relay {
	statementLim := lim
	statementLim.ChallengePerSource, statementLim.ChallengePerGateway, statementLim.ChallengeTotal =
		lim.StatementPerSource, lim.StatementPerGateway, lim.StatementTotal
	return &Relay{lim: lim, checker: checker, challenges: newChallengeLimiter(lim), statements: newChallengeLimiter(statementLim),
		entries: map[lineKey]*entry{}, pending: map[int]int{}, prefixes: map[portPrefix]int{}, lostCh: make(chan struct{})}
}

// SetLine adds or replaces a lease's line. A changed line closes the lease's open connections.
func (r *Relay) SetLine(l Line) error {
	if len(l.HostPort) == 0 || len(l.HostPort) > MaxHostPort || l.ContainerPort == 0 || len(l.GatewayKey) != ed25519.PublicKeySize {
		return ErrMalformed
	}
	if l.Expires <= 0 {
		return ErrMalformed // LH25, RW3: a line without an end, or an end at or below zero, is not taken
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lost || time.Now().Unix() >= l.Expires {
		return ErrRefused
	}
	key := lineKey{lease: l.Lease, gateway: l.Gateway}
	if e, ok := r.entries[key]; ok {
		if e.line.HostPort == l.HostPort && e.line.Container == l.Container && e.line.ContainerID == l.ContainerID &&
			e.line.ContainerPort == l.ContainerPort && e.line.Gateway == l.Gateway && e.line.Digest == l.Digest &&
			e.line.Provider == l.Provider && e.line.Genesis == l.Genesis && string(e.line.GatewayKey) == string(l.GatewayKey) &&
			e.line.Expires == l.Expires {
			return nil
		}
		// A changed line, its expiry included, replaces the old one and closes its connections now.
		r.closeLocked(key)
		delete(r.entries, key)
	}
	e := &entry{line: l, conns: map[*conn]struct{}{}, perGW: map[[32]byte]int{}}
	// The line's connections close at its expiry, not at the next refusal (LH25).
	e.timer = time.AfterFunc(time.Until(time.Unix(l.Expires, 0)), func() { r.expire(key, e) })
	r.entries[key] = e
	return nil
}

// expire drops a line at its expiry and closes its connections, if it is still the same line.
func (r *Relay) expire(key lineKey, e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.entries[key]; ok && cur == e {
		r.closeLocked(key)
		delete(r.entries, key)
	}
}

// RemoveLine drops a lease and closes its connections.
func (r *Relay) RemoveLine(lease uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.entries {
		if k.lease == lease {
			r.closeLocked(k)
			delete(r.entries, k)
		}
	}
}

// RemoveGateway drops one line of a lease and closes its connections (LH33: only that line).
func (r *Relay) RemoveGateway(lease uint64, gateway [32]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := lineKey{lease: lease, gateway: gateway}
	r.closeLocked(k)
	delete(r.entries, k)
}

// CloseAll drops every line and closes every connection. The relay calls it when it loses the Agent.
func (r *Relay) CloseAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.entries {
		r.closeLocked(k)
	}
	r.entries = map[lineKey]*entry{}
}

// closeLocked closes a lease's connections. The caller holds r.mu.
func (r *Relay) closeLocked(key lineKey) {
	e, ok := r.entries[key]
	if !ok {
		return
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	for c := range e.conns {
		c.close()
	}
	r.total -= len(e.conns)
	e.conns = map[*conn]struct{}{}
	e.perGW = map[[32]byte]int{}
}

// Serve accepts connections on ln until ctx is done or ln fails.
func (r *Relay) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go r.Handle(c)
	}
}

func prefixOf(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	// IPv6: the /64 is the unit.
	return strings.ToLower(ip.Mask(net.CIDRMask(64, 128)).String())
}

// hostPortNumber is the port of a published host:port, or -1 when it is not one.
func hostPortNumber(hostPort string) int {
	_, text, err := net.SplitHostPort(hostPort)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > 65535 {
		return -1
	}
	return n
}

// localTCPPort is the port a connection arrived on, or -1 when it did not arrive on TCP.
func localTCPPort(c net.Conn) int {
	addr, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return -1
	}
	return addr.Port
}

// routeLog keeps one refusal line per port per minute, so a scanner cannot fill the log.
var routeLog = struct {
	sync.Mutex
	at map[int]time.Time
}{at: map[int]time.Time{}}

func logRoute(port int, why string) {
	routeLog.Lock()
	defer routeLog.Unlock()
	now := time.Now()
	if last, ok := routeLog.at[port]; ok && now.Sub(last) < time.Minute {
		return
	}
	routeLog.at[port] = now
	log.Printf("ingressrelay: port %d: %s; the connection is closed before any byte reaches a container", port, why)
}

// published reports whether a line publishes the port.
func (r *Relay) published(port int) bool {
	if port < 1 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		if hostPortNumber(e.line.HostPort) == port {
			return true
		}
	}
	return false
}

// Handle runs one connection: the opening, the proof of the signature, the container check, and
// the forwarding. Every refusal closes the connection, and no byte reaches the container before
// the checks have passed. A connection is served only on a port that a line publishes, and only for
// a line published on that same port: an opening, a challenge or a statement request that names a
// lease of another port is refused on the port it came to.
func (r *Relay) Handle(c net.Conn) {
	localPort := localTCPPort(c)
	if !r.published(localPort) {
		// Closed before a byte is read, so it takes no place.
		logRoute(localPort, "no line publishes this port")
		c.Close()
		return
	}
	prefix := prefixOf(c.RemoteAddr())
	if !r.takePending(localPort, prefix) {
		c.Close()
		return
	}
	pendingHeld := true
	releasePending := func() {
		if pendingHeld {
			pendingHeld = false
			r.releasePending(localPort, prefix)
		}
	}
	defer releasePending()

	_ = c.SetDeadline(time.Now().Add(r.lim.OpeningTimeout))
	var kind [1]byte
	if _, err := io.ReadFull(c, kind[:]); err != nil {
		c.Close()
		return
	}
	switch kind[0] {
	case challengeframe.Kind:
		// A challenge is answered here, and no byte of it reaches the container.
		r.answerChallenge(c, prefix, localPort)
		return
	case challengeframe.StatementKind:
		// A key statement is served here too, to a verified gateway only; no byte reaches the container.
		r.answerStatement(c, prefix, localPort)
		return
	case OpeningKind:
	default:
		// An unknown first byte closes with no answer, as before.
		c.Close()
		return
	}
	buf := make([]byte, OpeningSize)
	buf[0] = kind[0]
	if _, err := io.ReadFull(c, buf[1:]); err != nil {
		c.Close()
		return
	}
	op, err := ParseOpening(buf)
	if err != nil {
		c.Close()
		return
	}
	r.mu.Lock()
	e, ok := r.entries[lineKey{lease: op.Lease, gateway: op.Gateway}]
	var line Line
	if ok {
		line = e.line
	}
	r.mu.Unlock()
	if ok && hostPortNumber(line.HostPort) != localPort {
		logRoute(localPort, "the opening names a lease published on another port")
		c.Close()
		return
	}
	if !ok || line.Digest != op.Digest || line.Gateway != op.Gateway {
		c.Close()
		return
	}
	if line.Expires != 0 && time.Now().Unix() >= line.Expires {
		c.Close()
		return
	}
	var nonce [NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		c.Close()
		return
	}
	if _, err := c.Write(nonce[:]); err != nil {
		c.Close()
		return
	}
	sig := make([]byte, ed25519.SignatureSize)
	if _, err := io.ReadFull(c, sig); err != nil {
		c.Close()
		return
	}
	msg, err := Message(line.Genesis, line.Gateway, line.Provider, line.Lease, line.HostPort, line.ContainerPort, line.Digest, nonce)
	if err != nil || !VerifyGateway(line.GatewayKey, msg, sig) {
		c.Close()
		return
	}
	releasePending()

	// Admission: the lease's line may have changed while the signature was checked, so the
	// check is against the line now.
	cn := &conn{lease: op.Lease, gateway: op.Gateway, client: c, key: lineKey{lease: op.Lease, gateway: op.Gateway}, entry: e}
	if !r.admit(cn) {
		c.Close()
		return
	}
	defer r.release(cn)

	// The container is checked after the connection is made (section 9b), so a container that
	// replaced the address between the check and the dial cannot receive the bytes (LH24).
	backend, err := net.DialTimeout("tcp", line.Container, r.lim.DialTimeout)
	if err != nil {
		cn.close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.lim.CheckTimeout)
	okCheck, err := r.checker.Check(ctx, line.Lease, line.ContainerID, line.Container)
	cancel()
	if err != nil || !okCheck {
		_ = backend.Close()
		cn.close()
		return
	}
	if !r.attach(cn, backend) {
		_ = backend.Close() // LH35: the backend is closed when the attach is refused, not left open
		cn.close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	r.forward(cn)
}

// takePending reserves an opening slot of a published port for an address prefix.
func (r *Relay) takePending(port int, prefix string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := portPrefix{port: port, prefix: prefix}
	if r.pending[port] >= r.lim.Pending || r.prefixes[key] >= r.lim.PendingPrefix {
		return false
	}
	r.pending[port]++
	r.prefixes[key]++
	return true
}

func (r *Relay) releasePending(port int, prefix string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := portPrefix{port: port, prefix: prefix}
	if r.pending[port]--; r.pending[port] == 0 {
		delete(r.pending, port)
	}
	if r.prefixes[key]--; r.prefixes[key] == 0 {
		delete(r.prefixes, key)
	}
}

// admit reserves a connection for the lease and the gateway, within the limits.
func (r *Relay) admit(cn *conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[cn.key]
	if !ok || e != cn.entry {
		return false
	}
	if len(e.conns) >= r.lim.PerLease || e.perGW[cn.gateway] >= r.lim.PerGatewayLease || r.total >= r.lim.PerAgent {
		return false
	}
	e.conns[cn] = struct{}{}
	e.perGW[cn.gateway]++
	r.total++
	return true
}

// attach records the backend connection, if the connection is still admitted.
func (r *Relay) attach(cn *conn, backend net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[cn.key]
	if !ok || e != cn.entry {
		return false
	}
	if _, admitted := e.conns[cn]; !admitted {
		return false
	}
	cn.backend = backend
	return true
}

func (r *Relay) release(cn *conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.entries[cn.key]; ok {
		if _, admitted := e.conns[cn]; admitted {
			delete(e.conns, cn)
			e.perGW[cn.gateway]--
			if e.perGW[cn.gateway] == 0 {
				delete(e.perGW, cn.gateway)
			}
			r.total--
		}
	}
	cn.close()
}

// forward copies bytes both ways, with an idle limit and a maximum age.
func (r *Relay) forward(cn *conn) {
	timer := time.AfterFunc(r.lim.MaxAge, cn.close)
	defer timer.Stop()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(r.lim.Idle))
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go pipe(cn.backend, cn.client)
	go pipe(cn.client, cn.backend)
	<-done
	cn.close()
	<-done
}

var errNoAgent = errors.New("ingressrelay: no agent")

// ErrRefused reports a line the relay will not take: the Agent is lost, or the declaration has ended.
var ErrRefused = errors.New("ingressrelay: the line is refused (the Agent is lost, or the declaration has ended)")

// MarkLost records that the Agent's link ended: every line and connection is dropped, and the relay
// refuses openings and new lines from then on (LH25).
func (r *Relay) MarkLost() {
	r.mu.Lock()
	if !r.lost {
		r.lost = true
		close(r.lostCh)
	}
	r.mu.Unlock()
	r.CloseAll()
}

// Lost is closed when the Agent's link ends. The command exits then, so its supervisor restarts it
// with a fresh link (LH34).
func (r *Relay) Lost() <-chan struct{} { return r.lostCh }
