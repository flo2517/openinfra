package ownname

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"github.com/openinfra/network/internal/pki"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// answerTo builds the resolver's reply to query: its question echoed, and one TXT answer per
// string set when txt is given. ad sets the validated flag; rcode sets the response code.
func answerTo(query []byte, qtype uint16, txt []string, ad bool, rcode byte) []byte {
	flags0, flags1 := byte(0x84), rcode
	if ad {
		flags1 |= 0x20
	}
	resp := []byte{query[0], query[1], flags0, flags1, 0, 1, 0, 0, 0, 0, 0, 0}
	resp = append(resp, query[12:]...) // the question as asked
	if len(txt) > 0 && qtype == typeTXT {
		resp[7] = 1 // one answer
		resp = append(resp, 0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60)
		rdata := []byte{}
		for _, s := range txt {
			rdata = append(rdata, byte(len(s)))
			rdata = append(rdata, s...)
		}
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
	}
	return resp
}

// A reply to a different question, or a truncated one, is silence, never a vote.
func TestAnswerToAnotherQuestionOrTruncatedIsRefused(t *testing.T) {
	q, _ := buildQuery(7, "_openinfra.shop.example.com", typeTXT)
	other, _ := buildQuery(7, "_openinfra.other.example.com", typeTXT)
	ok := answerTo(q, typeTXT, []string{"x"}, true, 0)
	if _, err := parseAnswer(ok, 7, "_openinfra.shop.example.com", typeTXT); err != nil {
		t.Fatalf("the right answer was refused: %v", err)
	}
	wrong := answerTo(other, typeTXT, []string{"x"}, true, 0)
	if _, err := parseAnswer(wrong, 7, "_openinfra.shop.example.com", typeTXT); err == nil {
		t.Fatal("an answer to another name was accepted")
	}
	trunc := append([]byte(nil), ok...)
	trunc[2] |= 0x02 // TC
	if _, err := parseAnswer(trunc, 7, "_openinfra.shop.example.com", typeTXT); err == nil {
		t.Fatal("a truncated answer was accepted")
	}
}

// DoH: two resolvers agree on the record over TLS; a third that fails is silent and does not
// spoil the agreement. The certificates are checked against the test servers' own roots.
func TestDoHResolversAgreeOverTLS(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(9)
	handler := func(serve bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !serve {
				http.Error(w, "down", http.StatusInternalServerError)
				return
			}
			body, _ := io.ReadAll(r.Body)
			qtype := binary.BigEndian.Uint16(body[len(body)-4:])
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(answerTo(body, qtype, []string{RecordString(h)}, true, 0))
		})
	}
	a := httptest.NewTLSServer(handler(true))
	b := httptest.NewTLSServer(handler(true))
	c := httptest.NewTLSServer(handler(false))
	defer a.Close()
	defer b.Close()
	defer c.Close()
	qs := []Querier{
		DoH(a.URL, a.Client()),
		DoH(b.URL, b.Client()),
		DoH(c.URL, c.Client()),
	}
	if got := CheckName(context.Background(), qs, name, h); got != AgreedPresent {
		t.Fatalf("two DoH resolvers with the record and one down: got %v, want AgreedPresent", got)
	}
}

// DoT: a resolver over TLS on its own port, with the certificate checked against the roots given.
func TestDoTResolverAnswersOverTLS(t *testing.T) {
	name := "_openinfra.shop.example.com"
	h := hashOf(9)
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS()
	defer srv.Close()
	cert := srv.TLS.Certificates[0]
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: pki.CurvePreferences()})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(hdr[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				qtype := binary.BigEndian.Uint16(q[len(q)-4:])
				resp := answerTo(q, qtype, []string{RecordString(h)}, true, 0)
				out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
				_, _ = c.Write(append(out, resp...))
			}(conn)
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	addr := ln.Addr().String()
	good := DoT(addr, "example.com", roots)
	if got := good.Query(context.Background(), name); !got.Answered || !got.AD {
		t.Fatalf("the DoT resolver did not answer with the validated flag: %+v", got)
	}
	// Without the roots the certificate is not trusted: the resolver is silent.
	untrusted := DoT(addr, "example.com", x509.NewCertPool())
	if got := untrusted.Query(context.Background(), name); got.Answered {
		t.Fatal("a resolver with an untrusted certificate answered")
	}
}

// A server failure or a refusal says nothing about the name: never "no CNAME".
func TestAFailedCNAMEAnswerIsSilence(t *testing.T) {
	for rcode, want := range map[byte]bool{0: true, 3: true, 2: false, 5: false} {
		resolver := Secure{Send: func(_ context.Context, query []byte) ([]byte, error) {
			return answerTo(query, typeCNAME, nil, true, rcode), nil
		}}
		if cname, answered := resolver.IsCNAME(context.Background(), "shop.example.com"); cname || answered != want {
			t.Fatalf("rcode %d: cname %v, answered %v, want answered %v", rcode, cname, answered, want)
		}
	}
}
