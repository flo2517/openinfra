package ownname

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
)

// stub is a loopback DNS server that answers TXT questions from a fixed map.
// A name missing from the map gets NXDOMAIN. A silent stub never answers.
type stub struct {
	conn   *net.UDPConn
	mu     sync.Mutex
	txt    map[string][]string
	silent bool
}

func startStub(t *testing.T) *stub {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &stub{conn: c, txt: map[string][]string{}}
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

func (s *stub) setSilent(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.silent = v
}

func (s *stub) serve() {
	buf := make([]byte, 512)
	for {
		n, peer, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		silent := s.silent
		s.mu.Unlock()
		if silent || n < 12 {
			continue
		}
		q := buf[:n]
		// Question name, lower-cased, from the wire format.
		i, name := 12, []string{}
		for i < n && q[i] != 0 {
			l := int(q[i])
			name = append(name, strings.ToLower(string(q[i+1:i+1+l])))
			i += 1 + l
		}
		i++ // root label
		if i+4 > n {
			continue
		}
		qname := strings.Join(name, ".")
		resp := []byte{q[0], q[1], 0x84, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
		s.mu.Lock()
		values, found := s.txt[qname]
		s.mu.Unlock()
		if !found {
			resp[3] = 0x83 // NXDOMAIN
		} else {
			resp[7] = byte(len(values)) // ANCOUNT: one record per value
		}
		resp = append(resp, q[12:i+4]...)
		if found {
			for _, v := range values {
				resp = append(resp, 0xC0, 0x0C)  // name: pointer to the question
				resp = append(resp, 0, 16, 0, 1) // TXT, IN
				resp = append(resp, 0, 0, 0, 60) // TTL
				rd := make([]byte, 2)
				binary.BigEndian.PutUint16(rd, uint16(len(v)+1))
				resp = append(resp, rd...)
				resp = append(resp, byte(len(v)))
				resp = append(resp, v...)
			}
		}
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
