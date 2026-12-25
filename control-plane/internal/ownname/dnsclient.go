package ownname

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"time"
)

// Querier asks one resolver for the TXT records of a name. A reply that comes
// back as an error other than "no such name" is silence (Answered false).
type Querier interface {
	Query(ctx context.Context, name string) Reply
}

// NetResolver asks one resolver at Addr (host:port) over UDP with the wire format
// of wire.go. It is for loopback tests in slice 2; DNS over an authenticated
// channel is slice 3.
type NetResolver struct {
	Addr    string
	Timeout time.Duration
}

func (r NetResolver) timeout() time.Duration {
	if r.Timeout == 0 {
		return 2 * time.Second
	}
	return r.Timeout
}

// exchange sends one question and returns the parsed response, or an error for silence.
func (r NetResolver) exchange(ctx context.Context, name string, qtype uint16) (response, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return response{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	q, err := buildQuery(id, name, qtype)
	if err != nil {
		return response{}, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", r.Addr)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()
	deadline := time.Now().Add(r.timeout())
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(q); err != nil {
		return response{}, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return response{}, err
		}
		resp, err := parseAnswer(buf[:n], id, name, qtype)
		if err != nil {
			continue // a stray or malformed datagram is not the answer
		}
		return resp, nil
	}
}

// Query returns the TXT records and the CNAME flag of name at this resolver.
// Silence (timeout, error) gives Answered false.
func (r NetResolver) Query(ctx context.Context, name string) Reply {
	return replyFor(ctx, r.exchange, name)
}

// exchanger sends one question for name and type and returns the checked answer, or an error
// for silence. NetResolver and the encrypted resolvers (secure.go) are exchangers.
type exchanger func(ctx context.Context, name string, qtype uint16) (response, error)

// replyFor builds one resolver's reply for the record name: the CNAME question first, then the
// TXT question. A SERVFAIL is an answer that does not count; silence is not an answer.
func replyFor(ctx context.Context, ex exchanger, name string) Reply {
	cname, cerr := ex(ctx, name, typeCNAME)
	if cerr != nil {
		return Reply{}
	}
	if cname.rcode == 2 {
		return Reply{Answered: true, Servfail: true}
	}
	if !rcodeIsAnswer(cname.rcode) {
		return Reply{} // DN49: REFUSED or another code is silence, not "absent"
	}
	for _, a := range cname.answers {
		if a.typ == typeCNAME {
			return Reply{Answered: true, CNAME: true, AD: cname.ad}
		}
	}
	txt, err := ex(ctx, name, typeTXT)
	if err != nil {
		return Reply{}
	}
	if txt.rcode == 2 {
		return Reply{Answered: true, Servfail: true, AD: txt.ad}
	}
	if !rcodeIsAnswer(txt.rcode) {
		return Reply{}
	}
	reply := Reply{Answered: true, AD: txt.ad}
	if txt.rcode == 3 {
		return reply // no such name: absent
	}
	for _, a := range txt.answers {
		if a.typ == typeTXT {
			reply.Records = append(reply.Records, a.pieces)
		}
	}
	return reply
}

// rcodeIsAnswer is true for NOERROR and NXDOMAIN, the two codes that say what the zone holds (DN49).
func rcodeIsAnswer(rcode int) bool { return rcode == 0 || rcode == 3 }

// IsCNAME reports whether name is a CNAME at this resolver. The second result is
// false when the resolver did not answer. It is used for the full name, which must
// not be a CNAME when a declaration is recorded (ADR-082 Amendment 1).
func (r NetResolver) IsCNAME(ctx context.Context, name string) (cname bool, answered bool) {
	resp, err := r.exchange(ctx, name, typeCNAME)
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

// CheckName asks exactly three queriers for the record name and agrees the answer for want.
// Any other number of queriers gives Unknown: the gateway is configured with three.
func CheckName(ctx context.Context, queriers []Querier, recordName string, want [32]byte) Outcome {
	return CheckNames(ctx, queriers, recordName, [][32]byte{want})[0]
}

// CheckNames judges several record hashes on one set of answers: each resolver is asked
// once, and every hash is judged on the same replies (DN26: the same record, one lookup).
func CheckNames(ctx context.Context, queriers []Querier, recordName string, wants [][32]byte) []Outcome {
	out := make([]Outcome, len(wants))
	if len(queriers) != Resolvers {
		for i := range out {
			out[i] = Unknown
		}
		return out
	}
	var replies [Resolvers]Reply
	var wg sync.WaitGroup
	for i, q := range queriers {
		wg.Add(1)
		go func(i int, q Querier) {
			defer wg.Done()
			replies[i] = q.Query(ctx, recordName)
		}(i, q)
	}
	wg.Wait()
	for i, w := range wants {
		out[i] = Agree(replies, w)
	}
	return out
}
