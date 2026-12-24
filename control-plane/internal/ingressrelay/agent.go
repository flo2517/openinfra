package ingressrelay

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// maxFrame bounds every message on the local socket (section 9a: bounded messages).
const maxFrame = 8 * 1024

// statementFrame bounds only the reply of the "statement" op: its hex is about 10.8 KB. Every
// other message, and every write, keeps maxFrame.
const statementFrame = 12 * 1024

// wireMsg is the local protocol. The Agent sends set, remove, closeall, and the answer to a check.
// The relay sends check. Every message is a u32 big-endian length, then JSON.
type wireMsg struct {
	Op            string    `json:"op"`
	ID            uint64    `json:"id,omitempty"`
	OK            bool      `json:"ok,omitempty"`
	Lease         uint64    `json:"lease,omitempty"`
	Gateway       string    `json:"gateway,omitempty"`
	Line          *wireLine `json:"line,omitempty"`
	ContainerID   string    `json:"container_id,omitempty"`
	ContainerAddr string    `json:"container_addr,omitempty"`
	// The challenge answer: the gateway's expiry, the challenge message and the gateway's
	// signature (hex for the byte fields), and the Agent's answer.
	Expires uint64 `json:"expires,omitempty"`
	Msg     string `json:"msg,omitempty"`
	Sig     string `json:"sig,omitempty"`
	Answer  string `json:"answer,omitempty"`
	// The key statement reply (hex, 5389 bytes): read with statementFrame, not maxFrame.
	Statement string `json:"statement,omitempty"`
}

type wireLine struct {
	Lease         uint64 `json:"lease"`
	HostPort      string `json:"host_port"`
	Container     string `json:"container"`
	ContainerID   string `json:"container_id"`
	ContainerPort uint16 `json:"container_port"`
	Genesis       string `json:"genesis"`
	Provider      string `json:"provider"`
	Gateway       string `json:"gateway"`
	GatewayKey    string `json:"gateway_key"`
	Digest        string `json:"digest"`
	Expires       int64  `json:"expires"` // always sent: 0 would mean no end, which the relay refuses (LH25)
}

func writeFrame(w io.Writer, m wireMsg) error {
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(body) > maxFrame {
		return errors.New("ingressrelay: frame too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	_, err = w.Write(append(hdr[:], body...))
	return err
}

func readFrame(r io.Reader) (wireMsg, error) {
	m, _, err := readFrameSized(r)
	return m, err
}

// readFrameSized also returns the body length. A frame longer than maxFrame is read only when it is a
// "statement" reply, judged by its op after decoding, so the bound for other ops is unchanged.
func readFrameSized(r io.Reader) (wireMsg, uint32, error) {
	var m wireMsg
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return m, 0, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > statementFrame {
		return m, 0, errors.New("ingressrelay: bad frame length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return m, n, err
	}
	err := json.Unmarshal(body, &m)
	if n > maxFrame && m.Op != "statement" {
		return m, n, errors.New("ingressrelay: frame too large for its op")
	}
	return m, n, err
}

func decodeHex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, errors.New("ingressrelay: expected 32 bytes of hex")
	}
	copy(out[:], b)
	return out, nil
}

func lineFromWire(w wireLine) (Line, error) {
	var l Line
	var err error
	l.Lease, l.HostPort, l.Container, l.ContainerID, l.ContainerPort = w.Lease, w.HostPort, w.Container, w.ContainerID, w.ContainerPort
	l.Expires = w.Expires
	if l.Genesis, err = decodeHex32(w.Genesis); err != nil {
		return l, err
	}
	if l.Provider, err = decodeHex32(w.Provider); err != nil {
		return l, err
	}
	if l.Gateway, err = decodeHex32(w.Gateway); err != nil {
		return l, err
	}
	if l.Digest, err = decodeHex32(w.Digest); err != nil {
		return l, err
	}
	key, err := hex.DecodeString(w.GatewayKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return l, errors.New("ingressrelay: gateway key is not 32 bytes")
	}
	l.GatewayKey = ed25519.PublicKey(key)
	return l, nil
}

// link is the relay's end of the local socket to the Agent. It implements Checker.
type link struct {
	conn  net.Conn
	relay *Relay

	wmu     sync.Mutex
	pmu     sync.Mutex
	next    uint64
	waiting map[uint64]chan wireMsg
}

// ConnectAgent opens the Agent's socket. The socket's owner must be expectedUID, and its
// directory must not be readable by anyone else (mode 0700 or stricter).
func ConnectAgent(path string, expectedUID uint32) (net.Conn, error) {
	dir, err := os.Stat(parentDir(path))
	if err != nil {
		return nil, err
	}
	// AW12: the directory is 0710 (the relay's group may only enter it, nobody else reaches the
	// socket): group read or write, and any access for others, are refused.
	if dir.Mode().Perm()&0o067 != 0 {
		return nil, errors.New("ingressrelay: the socket directory is open to its group for reading or writing, or to others")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || raw.Uid != expectedUID {
		return nil, errors.New("ingressrelay: the socket is not owned by the Agent's user")
	}
	return net.Dial("unix", path)
}

func parentDir(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}

// Attach runs the relay's side of the link: it reads the Agent's updates and answers checks.
// When the Agent is lost, every connection is closed (section 9a).
func Attach(conn net.Conn, lim Limits) *Relay {
	l := &link{conn: conn, waiting: map[uint64]chan wireMsg{}}
	r := New(lim, l)
	l.relay = r
	go l.read()
	return r
}

func (l *link) read() {
	defer func() {
		l.relay.MarkLost()
		l.conn.Close()
	}()
	for {
		m, _, err := readFrameSized(l.conn)
		if err != nil {
			return
		}
		switch m.Op {
		case "set":
			if m.Line == nil {
				return
			}
			line, err := lineFromWire(*m.Line)
			if err != nil {
				return
			}
			// A refused line ends only that line (LH33): an expired or refused line does not end the link.
			if err := l.relay.SetLine(line); err != nil {
				// RL1: a refused line replaces nothing, so the old line of that gateway goes too.
				if errors.Is(err, ErrRefused) || errors.Is(err, ErrMalformed) {
					l.relay.RemoveGateway(line.Lease, line.Gateway)
					break
				}
				return
			}
		case "remove":
			// LH25 and RW2: a remove names the gateway whose line ends. One that names none is
			// ignored: it must not drop the lease's other gateways' lines.
			if m.Gateway == "" {
				break
			}
			gw, err := decodeHex32(m.Gateway)
			if err != nil {
				return
			}
			l.relay.RemoveGateway(m.Lease, gw)
		case "closeall":
			l.relay.CloseAll()
		case "checked", "answered", "statement":
			l.pmu.Lock()
			ch, ok := l.waiting[m.ID]
			delete(l.waiting, m.ID)
			l.pmu.Unlock()
			if ok {
				ch <- m
			}
		default:
			return
		}
	}
}

// register makes a reply slot for a new request on the link.
func (l *link) register() (uint64, chan wireMsg) {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	l.next++
	ch := make(chan wireMsg, 1)
	l.waiting[l.next] = ch
	return l.next, ch
}

func (l *link) unregister(id uint64) {
	l.pmu.Lock()
	delete(l.waiting, id)
	l.pmu.Unlock()
}

// send writes one request frame on the link.
func (l *link) send(m wireMsg) error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	// LH35: a write to the Agent cannot hold the link past the check timeout.
	if d := l.relay.lim.CheckTimeout; d > 0 {
		_ = l.conn.SetWriteDeadline(time.Now().Add(d))
	}
	err := writeFrame(l.conn, m)
	_ = l.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		// RL2: a partial frame would shift everything after it, so the link is closed; the read
		// loop then marks the relay lost.
		_ = l.conn.Close()
	}
	return err
}

// Check implements Checker: it asks the Agent, and a timeout or a broken link is a no.
func (l *link) Check(ctx context.Context, lease uint64, containerID, containerAddr string) (bool, error) {
	id, ch := l.register()
	defer l.unregister(id)
	if err := l.send(wireMsg{Op: "check", ID: id, Lease: lease, ContainerID: containerID, ContainerAddr: containerAddr}); err != nil {
		return false, err
	}
	select {
	case m := <-ch:
		return m.OK, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// Answer implements Answerer: the Agent signs the challenge only for a lease it runs and a host:port
// declared for it. A timeout, a refusal or a broken link is no answer.
func (l *link) Answer(ctx context.Context, lease uint64, gateway [32]byte, expires uint64, msg, sig []byte) ([]byte, error) {
	id, ch := l.register()
	defer l.unregister(id)
	err := l.send(wireMsg{
		Op: "answer", ID: id, Lease: lease, Gateway: hex.EncodeToString(gateway[:]), Expires: expires,
		Msg: hex.EncodeToString(msg), Sig: hex.EncodeToString(sig),
	})
	if err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		if !m.OK || m.Answer == "" {
			return nil, errors.New("ingressrelay: the Agent did not answer the challenge")
		}
		return hex.DecodeString(m.Answer)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// CheckRelayUser refuses a relay that runs as root or as the Agent's own uid (AW12): the relay must
// be a user of its own, so that a compromise of the relay does not hand over the Agent's files.
func CheckRelayUser(relayUID, agentUID uint32) error {
	if relayUID == 0 {
		return errors.New("ingressrelay: refusing to run as root: run the relay as its own user (AW12)")
	}
	if relayUID == agentUID {
		return errors.New("ingressrelay: refusing to run as the Agent's user: run the relay as its own user (AW12)")
	}
	return nil
}

// PeerUID returns the uid of the process on the other end of a Unix socket (SO_PEERCRED). The
// Agent uses it to accept only the relay's user.
func PeerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

// EncodeLine turns a line into the wire form the Agent sends. It exists so that the Agent's side
// and the tests produce the same bytes.
func EncodeLine(l Line) wireLine {
	return wireLine{
		Lease: l.Lease, HostPort: l.HostPort, Container: l.Container, ContainerID: l.ContainerID,
		ContainerPort: l.ContainerPort,
		Genesis:       hex.EncodeToString(l.Genesis[:]), Provider: hex.EncodeToString(l.Provider[:]),
		Gateway: hex.EncodeToString(l.Gateway[:]), GatewayKey: hex.EncodeToString(l.GatewayKey),
		Digest:  hex.EncodeToString(l.Digest[:]),
		Expires: l.Expires,
	}
}

// WriteSet sends one set message (the Agent's side).
func WriteSet(w io.Writer, l Line) error {
	wl := EncodeLine(l)
	return writeFrame(w, wireMsg{Op: "set", Line: &wl})
}

// WriteRemove sends one remove message for one gateway's line of a lease (the Agent's side).
func WriteRemove(w io.Writer, lease uint64, gateway [32]byte) error {
	return writeFrame(w, wireMsg{Op: "remove", Lease: lease, Gateway: hex.EncodeToString(gateway[:])})
}

// ReadCheck reads one check request (the Agent's side).
func ReadCheck(r io.Reader) (id, lease uint64, containerID, containerAddr string, err error) {
	m, err := readFrame(r)
	if err != nil {
		return 0, 0, "", "", err
	}
	if m.Op != "check" {
		return 0, 0, "", "", fmt.Errorf("ingressrelay: expected check, got %q", m.Op)
	}
	return m.ID, m.Lease, m.ContainerID, m.ContainerAddr, nil
}

// WriteChecked answers a check (the Agent's side).
func WriteChecked(w io.Writer, id uint64, ok bool) error {
	return writeFrame(w, wireMsg{Op: "checked", ID: id, OK: ok})
}

// Statement implements StatementAnswerer: the Agent returns the key statement of the lease it runs for
// a verified gateway. A timeout, a refusal, a wrong length or a broken link is no statement.
func (l *link) Statement(ctx context.Context, lease uint64, gateway [32]byte, expires uint64) ([]byte, error) {
	id, ch := l.register()
	defer l.unregister(id)
	if err := l.send(wireMsg{Op: "statement", ID: id, Lease: lease, Gateway: hex.EncodeToString(gateway[:]), Expires: expires}); err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		if !m.OK || m.Statement == "" {
			return nil, errors.New("ingressrelay: the Agent did not return the statement")
		}
		return hex.DecodeString(m.Statement)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
