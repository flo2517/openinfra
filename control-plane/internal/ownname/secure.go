package ownname

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"github.com/openinfra/network/internal/pki"
	"io"
	"net"
	"net/http"
	"time"
)

// Send carries one DNS query message to a resolver and returns its reply message. The
// encrypted transports (DoT, DoH) are Sends over an authenticated channel: the server name
// is checked against the certificate, and the address is fixed in the gateway's configuration.
type Send func(ctx context.Context, msg []byte) ([]byte, error)

// maxReply bounds one reply message: DNS over TCP and HTTPS carry at most 64 KiB.
const maxReply = 65535

// Secure is a Querier over one Send. A Secure with a nil Send answers nothing (silence).
type Secure struct {
	Send    Send
	Timeout time.Duration // per question; zero means 2 seconds
}

func (s Secure) timeout() time.Duration {
	if s.Timeout == 0 {
		return 2 * time.Second
	}
	return s.Timeout
}

// exchange sends one question and returns the checked answer, or an error for silence.
func (s Secure) exchange(ctx context.Context, name string, qtype uint16) (response, error) {
	if s.Send == nil {
		return response{}, errors.New("ownname: resolver has no transport")
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return response{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	q, err := buildQuery(id, name, qtype)
	if err != nil {
		return response{}, err
	}
	qctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	reply, err := s.Send(qctx, q)
	if err != nil {
		return response{}, err
	}
	return parseAnswer(reply, id, name, qtype)
}

// Query returns the reply of this resolver for the record name.
func (s Secure) Query(ctx context.Context, name string) Reply {
	return replyFor(ctx, s.exchange, name)
}

// IsCNAME reports whether name is a CNAME at this resolver. answered is false on silence
// and on an answer that says nothing about the name, such as a server failure.
func (s Secure) IsCNAME(ctx context.Context, name string) (cname bool, answered bool) {
	resp, err := s.exchange(ctx, name, typeCNAME)
	if err != nil || !rcodeIsAnswer(resp.rcode) {
		return false, false
	}
	for _, a := range resp.answers {
		if a.typ == typeCNAME {
			return true, true
		}
	}
	return false, true
}

// DoT returns a resolver over DNS over TLS at addr (host:port), with the certificate checked
// for serverName against roots. roots nil uses the system roots. Verification is never off.
func DoT(addr, serverName string, roots *x509.CertPool) Secure {
	cfg := &tls.Config{ServerName: serverName, RootCAs: roots, MinVersion: tls.VersionTLS12, CurvePreferences: pki.CurvePreferences()}
	return Secure{Send: func(ctx context.Context, msg []byte) ([]byte, error) {
		d := tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		out := make([]byte, 2, 2+len(msg))
		binary.BigEndian.PutUint16(out, uint16(len(msg)))
		if _, err := conn.Write(append(out, msg...)); err != nil {
			return nil, err
		}
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, err
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(conn, body); err != nil {
			return nil, err
		}
		return body, nil
	}}
}

// DoH returns a resolver over DNS over HTTPS at url (RFC 8484, POST, wire format), with the
// certificate checked by the client's TLS configuration. A nil client uses a default client
// that refuses redirects.
func DoH(url string, client *http.Client) Secure {
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return Secure{Send: func(ctx context.Context, msg []byte) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(msg))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New("ownname: DoH resolver answered " + resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, maxReply))
	}}
}

// StartCheck is the start check of the resolvers (ADR-082 Amendment 1): each resolver must give
// SERVFAIL for a name signed badly on purpose and a validated answer (AD) for a correctly signed
// name. A resolver that fails is named in the error; the gateway does not start its own-domain
// checks with it.
func StartCheck(ctx context.Context, queriers []Querier, badName, goodName string) error {
	if len(queriers) != Resolvers {
		return errors.New("ownname: the start check needs exactly three resolvers")
	}
	for i, q := range queriers {
		bad := q.Query(ctx, badName)
		good := q.Query(ctx, goodName)
		if !ResolverUsable(bad, good) {
			return errors.New("ownname: resolver " + string(rune('1'+i)) + " failed the start check")
		}
	}
	return nil
}
