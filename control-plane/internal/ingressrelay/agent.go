package ingressrelay

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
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

	"golang.org/x/sys/unix"
)

// maxFrame bounds every message on the local socket (section 9a: bounded messages).
const maxFrame = 8 * 1024

// wireMsg is the local protocol. The Agent sends set, remove, closeall, and the answer to a check.
// The relay sends check. Every message is a u32 big-endian length, then JSON.
type wireMsg struct {
	Op            string    `json:"op"`
	ID            uint64    `json:"id,omitempty"`
	OK            bool      `json:"ok,omitempty"`
	Lease         uint64    `json:"lease,omitempty"`
	Line          *wireLine `json:"line,omitempty"`
	ContainerID   string    `json:"container_id,omitempty"`
	ContainerAddr string    `json:"container_addr,omitempty"`
	// The challenge answer: the gateway's account, its expiry, the challenge message and the
	// gateway's signature (base64 for the byte fields), and the Agent's answer.
	Gateway string `json:"gateway,omitempty"`
	Expires uint64 `json:"expires,omitempty"`
	Msg     string `json:"msg,omitempty"`
	Sig     string `json:"sig,omitempty"`
	Answer  string `json:"answer,omitempty"`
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
	var m wireMsg
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return m, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrame {
		return m, errors.New("ingressrelay: bad frame length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return m, err
	}
	return m, json.Unmarshal(body, &m)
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
	if dir.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("ingressrelay: the socket directory is readable by others")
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
		l.relay.CloseAll()
		l.conn.Close()
	}()
	for {
		m, err := readFrame(l.conn)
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
			if err := l.relay.SetLine(line); err != nil {
				return
			}
		case "remove":
			l.relay.RemoveLine(m.Lease)
		case "closeall":
			l.relay.CloseAll()
		case "checked", "answered":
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
	return writeFrame(l.conn, m)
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

// Answer implements Answerer: the Agent signs the challenge only for a lease it runs and a host name
// declared for it. A timeout, a refusal or a broken link is no answer.
func (l *link) Answer(ctx context.Context, lease uint64, gateway [32]byte, expires uint64, msg, sig []byte) ([]byte, error) {
	id, ch := l.register()
	defer l.unregister(id)
	err := l.send(wireMsg{
		Op: "answer", ID: id, Lease: lease, Gateway: hex.EncodeToString(gateway[:]), Expires: expires,
		Msg: base64.StdEncoding.EncodeToString(msg), Sig: base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		if !m.OK || m.Answer == "" {
			return nil, errors.New("ingressrelay: the Agent did not answer the challenge")
		}
		return base64.StdEncoding.DecodeString(m.Answer)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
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
		Digest: hex.EncodeToString(l.Digest[:]),
	}
}

// WriteSet sends one set message (the Agent's side).
func WriteSet(w io.Writer, l Line) error {
	wl := EncodeLine(l)
	return writeFrame(w, wireMsg{Op: "set", Line: &wl})
}

// WriteRemove sends one remove message (the Agent's side).
func WriteRemove(w io.Writer, lease uint64) error {
	return writeFrame(w, wireMsg{Op: "remove", Lease: lease})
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
