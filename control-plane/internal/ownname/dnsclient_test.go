package ownname

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
)

// stub is a loopback DNS server. It answers TXT questions from txt, CNAME questions
// from cname, and NXDOMAIN for a name in neither. A silent stub never answers.
// servfail answers SERVFAIL for every question.
type stub struct {
	conn     *net.UDPConn
	mu       sync.Mutex
	txt      map[string][]string
	cname    map[string]bool
	silent   bool
	servfail bool
}

func startStub(t *testing.T) *stub {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &stub{conn: c, txt: map[string][]string{}, cname: map[string]bool{}}
	t.Cleanup(func() { c.Close() })
	go s.serve()
	return s
}

func (s *stub) addr() string { return s.conn.LocalAddr().String() }

func (s *stub) set(name string, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txt[name] = values
}

func (s *stub) setCNAME(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cname[name] = true
}

func (s *stub) setSilent(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.silent = v
}

func (s *stub) setServfail(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servfail = v
}

// encodeName writes labels with no compression.
func encodeName(name string) []byte {
	var out []byte
	for _, l := range strings.Split(name, ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

func (s *stub) serve() {
	buf := make([]byte, 512)
	for {
		n, peer, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		silent, servfail := s.silent, s.servfail
		s.mu.Unlock()
		if silent || n < 12 {
			continue
		}
		q := buf[:n]
		// Question name, lower-cased, from the wire format.
		i, labels := 12, []string{}
		for i < n && q[i] != 0 {
			l := int(q[i])
			labels = append(labels, strings.ToLower(string(q[i+1:i+1+l])))
			i += 1 + l
		}
		i++ // root label
		if i+4 > n {
			continue
		}
		qtype := binary.BigEndian.Uint16(q[i:])
		qname := strings.Join(labels, ".")

		s.mu.Lock()
		values, hasTXT := s.txt[qname]
		isCNAME := s.cname[qname]
		s.mu.Unlock()

		resp := []byte{q[0], q[1], 0x84, 0x20, 0, 1, 0, 0, 0, 0, 0, 0} // AD: a validating resolver
		var answers []byte
		count := 0
		switch {
		case servfail:
			resp[3] = 0x22 // SERVFAIL, AD kept
		case qtype == typeCNAME && isCNAME:
			answers = append(answers, 0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60)
			target := encodeName("target.example.net")
			answers = binary.BigEndian.AppendUint16(answers, uint16(len(target)))
			answers = append(answers, target...)
			count = 1
		case qtype == typeTXT && hasTXT:
			for _, v := range values {
				answers = append(answers, 0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60)
				answers = binary.BigEndian.AppendUint16(answers, uint16(len(v)+1))
				answers = append(answers, byte(len(v)))
				answers = append(answers, v...)
				count++
			}
		case qtype == typeTXT || qtype == typeCNAME:
			if !hasTXT && !isCNAME {
				resp[3] = 0x23 // NXDOMAIN, AD kept
			}
		}
		resp[7] = byte(count)
		resp = append(resp, q[12:i+4]...)
		resp = append(resp, answers...)
		s.conn.WriteToUDP(resp, peer)
	}
}

func TestTwoStubsAgreeOnTheRecord(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(9)
	value := RecordString(h)
	a, b, c := startStub(t), startStub(t), startStub(t)
	a.set(name, value)
	b.set(name, value)
	c.set(name) // present but without the record
	qs := []Querier{NetResolver{Addr: a.addr()}, NetResolver{Addr: b.addr()}, NetResolver{Addr: c.addr()}}
	if got := CheckName(context.Background(), qs, name, h); got != AgreedPresent {
		t.Fatalf("two stubs with the record: got %v, want AgreedPresent", got)
	}
}

func TestOneSilentStubKeepsTheAgreement(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(9)
	value := RecordString(h)
	a, b, c := startStub(t), startStub(t), startStub(t)
	a.set(name, value)
	b.set(name, value)
	c.setSilent(true)
	qs := []Querier{NetResolver{Addr: a.addr()}, NetResolver{Addr: b.addr()}, NetResolver{Addr: c.addr(), Timeout: 300e6}}
	if got := CheckName(context.Background(), qs, name, h); got != AgreedPresent {
		t.Fatalf("one silent stub: got %v, want AgreedPresent", got)
	}
}

func TestTheRecordGoneAtTwoStubsIsAgreedAbsent(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(9)
	a, b, c := startStub(t), startStub(t), startStub(t)
	a.set(name, RecordString(h))
	// b and c have no record name at all: NXDOMAIN.
	qs := []Querier{NetResolver{Addr: a.addr()}, NetResolver{Addr: b.addr()}, NetResolver{Addr: c.addr()}}
	if got := CheckName(context.Background(), qs, name, h); got != AgreedAbsent {
		t.Fatalf("two stubs without the record: got %v, want AgreedAbsent", got)
	}
}

func TestOneStubAloneDoesNotAgree(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(9)
	a := startStub(t)
	a.set(name, RecordString(h))
	b := startStub(t)
	b.setSilent(true)
	c := startStub(t)
	c.setSilent(true)
	qs := []Querier{NetResolver{Addr: a.addr(), Timeout: 300e6}, NetResolver{Addr: b.addr(), Timeout: 300e6}, NetResolver{Addr: c.addr(), Timeout: 300e6}}
	if got := CheckName(context.Background(), qs, name, h); got != Unknown {
		t.Fatalf("one answer alone: got %v, want Unknown", got)
	}
}

func TestACNAMEAtTheRecordNameCountsAsAbsent(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(40)
	a, b, c := startStub(t), startStub(t), startStub(t)
	a.set(name, RecordString(h))
	a.setCNAME(name)
	b.setCNAME(name)
	c.set(name, RecordString(h))
	qs := []Querier{NetResolver{Addr: a.addr()}, NetResolver{Addr: b.addr()}, NetResolver{Addr: c.addr()}}
	if got := CheckName(context.Background(), qs, name, h); got != AgreedAbsent {
		t.Fatalf("two resolvers with a CNAME at the record name: got %v, want AgreedAbsent", got)
	}
}

func TestTheFullNameIsCheckedForACNAME(t *testing.T) {
	a := startStub(t)
	a.setCNAME("shop.example.com")
	if cname, answered := (NetResolver{Addr: a.addr()}).IsCNAME(context.Background(), "shop.example.com"); !cname || !answered {
		t.Fatalf("a CNAME at the full name: cname %v answered %v", cname, answered)
	}
	b := startStub(t)
	if cname, answered := (NetResolver{Addr: b.addr()}).IsCNAME(context.Background(), "shop.example.com"); cname || !answered {
		t.Fatalf("no CNAME: cname %v answered %v", cname, answered)
	}
}

func TestServfailDoesNotCountAsAVote(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(41)
	a, b, c := startStub(t), startStub(t), startStub(t)
	a.set(name, RecordString(h))
	b.set(name, RecordString(h))
	c.setServfail(true)
	qs := []Querier{NetResolver{Addr: a.addr()}, NetResolver{Addr: b.addr()}, NetResolver{Addr: c.addr()}}
	if got := CheckName(context.Background(), qs, name, h); got != AgreedPresent {
		t.Fatalf("two agreeing and one SERVFAIL: got %v, want AgreedPresent", got)
	}
}

func TestWireQueryRoundTrip(t *testing.T) {
	q, err := buildQuery(0x1234, "shop.example.com", typeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(q[0:]) != 0x1234 || binary.BigEndian.Uint16(q[4:]) != 1 {
		t.Fatal("bad query header")
	}
	if _, err := buildQuery(1, "bad..name", typeTXT); err == nil {
		t.Fatal("an empty label was encoded")
	}
	// A response with a compressed name and two TXT pieces in one record.
	resp := []byte{0x12, 0x34, 0x80, 0x20, 0, 1, 0, 1, 0, 0, 0, 0}
	resp = append(resp, q[12:]...) // question echoed
	resp = append(resp, 0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60, 0, 6, 2, 'a', 'b', 2, 'c', 'd')
	r, err := parseResponse(resp, 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	if !r.ad || r.rcode != 0 || len(r.answers) != 1 || strings.Join(r.answers[0].pieces, "|") != "ab|cd" {
		t.Fatalf("parsed %+v", r)
	}
}
