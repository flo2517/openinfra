package gateway

// GW5: the gateway reads the TLS server name from a ClientHello and picks a
// route by an exact match. It never terminates TLS, and the bytes it read are
// returned so they can be replayed to the chosen backend unchanged.
//
// Limits, all checked before anything is allocated or read further:
//   - one TLS record, at most maxClientHelloRecord bytes (RFC 8446 section 5.1);
//   - a ClientHello that spans records is refused;
//   - one absolute deadline for the whole read.
//
// A name is never resolved and never logged by this code.

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const (
	maxClientHelloRecord = 16384
	maxHostNameLen       = 253
	recordTypeHandshake  = 22
	handshakeClientHello = 1
	extServerName        = 0
	nameTypeHostName     = 0
)

var (
	ErrNotClientHello  = errors.New("the first record is not a TLS ClientHello")
	ErrHelloTooLarge   = errors.New("the ClientHello record is larger than the cap")
	ErrHelloMalformed  = errors.New("the ClientHello is malformed")
	ErrNoServerName    = errors.New("the ClientHello carries no host name")
	ErrHostNameRefused = errors.New("the host name is not a plain lowercase DNS name")
)

// ReadServerName reads the first TLS record from conn before the deadline and
// returns the host name it carries, in lower case. It also returns the raw bytes
// it read, so the caller can replay them to the backend. A trailing dot or any
// other byte that is not a plain name is refused.
func ReadServerName(conn net.Conn, deadline time.Time) (string, []byte, error) {
	if err := conn.SetReadDeadline(deadline); err != nil {
		return "", nil, err
	}
	defer conn.SetReadDeadline(time.Time{})

	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", header, err
	}
	if header[0] != recordTypeHandshake || header[1] != 3 {
		return "", header, ErrNotClientHello
	}
	n := int(binary.BigEndian.Uint16(header[3:5]))
	if n > maxClientHelloRecord {
		return "", header, ErrHelloTooLarge // refused before the body is read or allocated
	}
	raw := make([]byte, 5+n)
	copy(raw, header)
	if _, err := io.ReadFull(conn, raw[5:]); err != nil {
		return "", raw[:5+n], err
	}
	name, err := parseClientHelloName(raw[5:])
	return name, raw, err
}

// parseClientHelloName reads the server name from a handshake record body. It
// checks every length against the bytes that remain.
func parseClientHelloName(body []byte) (string, error) {
	if len(body) < 4 || body[0] != handshakeClientHello {
		return "", ErrNotClientHello
	}
	hlen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if hlen != len(body)-4 {
		return "", ErrHelloMalformed // spans records or has trailing bytes
	}
	c := cursor{b: body[4:]}
	if !c.skip(2 + 32) { // legacy version, random
		return "", ErrHelloMalformed
	}
	sid, ok := c.vec8()
	if !ok || len(sid) > 32 {
		return "", ErrHelloMalformed
	}
	if _, ok := c.vec16(); !ok { // cipher suites
		return "", ErrHelloMalformed
	}
	if _, ok := c.vec8(); !ok { // compression methods
		return "", ErrHelloMalformed
	}
	if c.empty() {
		return "", ErrNoServerName
	}
	exts, ok := c.vec16()
	if !ok || !c.empty() {
		return "", ErrHelloMalformed
	}
	e := cursor{b: exts}
	var name string
	seen := false
	for !e.empty() {
		typ, ok := e.u16()
		if !ok {
			return "", ErrHelloMalformed
		}
		data, ok := e.vec16()
		if !ok {
			return "", ErrHelloMalformed
		}
		if typ != extServerName {
			continue
		}
		if seen {
			return "", ErrHelloMalformed // SN3: TLS allows one server_name extension
		}
		seen = true
		n, err := serverNameList(data)
		if err != nil {
			return "", err
		}
		name = n
	}
	if !seen {
		return "", ErrNoServerName
	}
	return name, nil
}

func serverNameList(data []byte) (string, error) {
	l := cursor{b: data}
	list, ok := l.vec16()
	if !ok || !l.empty() {
		return "", ErrHelloMalformed
	}
	n := cursor{b: list}
	var name string
	found := false
	for !n.empty() {
		typ, ok := n.u8()
		if !ok {
			return "", ErrHelloMalformed
		}
		nm, ok := n.vec16()
		if !ok {
			return "", ErrHelloMalformed
		}
		if typ != nameTypeHostName {
			continue
		}
		if found {
			return "", ErrHelloMalformed // SN3: one host name per hello
		}
		// DNS names are case-insensitive: ASCII upper case is lowered before the
		// exact match. Anything else that is not a plain name is still refused.
		lower := lowerASCII(nm)
		if !plainHostName(lower) {
			return "", ErrHostNameRefused
		}
		name = string(lower)
		found = true
	}
	if !found {
		return "", ErrNoServerName
	}
	return name, nil
}

// lowerASCII returns b with ASCII upper case lowered. Other bytes are unchanged.
func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, ch := range b {
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		out[i] = ch
	}
	return out
}

// plainHostName accepts lowercase ASCII letters, digits, '-' and '.', with no
// empty label, no leading or trailing dot and no more than 253 bytes.
func plainHostName(b []byte) bool {
	if len(b) == 0 || len(b) > maxHostNameLen || b[0] == '.' || b[len(b)-1] == '.' {
		return false
	}
	prev := byte('.')
	for _, ch := range b {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '-':
		case ch == '.':
			if prev == '.' {
				return false
			}
		default:
			return false
		}
		prev = ch
	}
	return true
}

// cursor reads big-endian fields and refuses to run past the end.
type cursor struct{ b []byte }

func (c *cursor) empty() bool { return len(c.b) == 0 }

func (c *cursor) skip(n int) bool {
	if n > len(c.b) {
		return false
	}
	c.b = c.b[n:]
	return true
}

func (c *cursor) u8() (byte, bool) {
	if len(c.b) < 1 {
		return 0, false
	}
	v := c.b[0]
	c.b = c.b[1:]
	return v, true
}

func (c *cursor) u16() (int, bool) {
	if len(c.b) < 2 {
		return 0, false
	}
	v := int(binary.BigEndian.Uint16(c.b))
	c.b = c.b[2:]
	return v, true
}

func (c *cursor) vec8() ([]byte, bool) {
	n, ok := c.u8()
	if !ok || int(n) > len(c.b) {
		return nil, false
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v, true
}

func (c *cursor) vec16() ([]byte, bool) {
	n, ok := c.u16()
	if !ok || n > len(c.b) {
		return nil, false
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v, true
}

// NameTable routes by exact host name. There is no wildcard and no suffix match.
type NameTable[T any] struct{ routes map[string]T }

// NewNameTable returns a table with the given exact names. Each name must pass
// the same plain-name rule as the ClientHello, or it is refused.
func NewNameTable[T any](routes map[string]T) (NameTable[T], error) {
	out := make(map[string]T, len(routes))
	for name, v := range routes {
		if !plainHostName([]byte(name)) {
			return NameTable[T]{}, ErrHostNameRefused
		}
		out[name] = v
	}
	return NameTable[T]{routes: out}, nil
}

// Lookup returns the route for an exact name. The name is never resolved.
func (t NameTable[T]) Lookup(name string) (T, bool) {
	v, ok := t.routes[name]
	return v, ok
}
