package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// A UDP responder that answers every TXT query with the given strings, one record each.
func fakeTXTServer(t *testing.T, strs ...string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if err := q.Unpack(buf[:n]); err != nil || len(q.Questions) != 1 {
				continue
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true},
				Questions: q.Questions,
			}
			for _, s := range strs {
				resp.Answers = append(resp.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.TXTResource{TXT: []string{s}},
				})
			}
			wire, err := resp.Pack()
			if err != nil {
				continue
			}
			pc.WriteTo(wire, addr)
		}
	}()
	return pc.LocalAddr().String()
}

// Declare lists every other v=oi4 string at the name, and not this declaration's own string or
// a string that is not a v=oi4 one. Each other string is quoted, so a control character shows.
func TestDeclareListsTheOtherOpeninfraStringsAtTheName(t *testing.T) {
	ours := "v=oi4 h=" + strings.Repeat("a", 64)
	other := "v=oi4 h=" + strings.Repeat("b", 64)
	server := fakeTXTServer(t, ours, other, "v=spf1 -all", "v=oi4 h=\x1b[31m")
	var out bytes.Buffer
	ownOtherStrings(context.Background(), server, "shop.example.test", ours, &out)
	got := out.String()
	if !strings.Contains(got, `"`+other+`"`) {
		t.Fatalf("the other string is not listed:\n%s", got)
	}
	if strings.Contains(got, `"`+ours+`"`) {
		t.Fatalf("this declaration's own string was listed as another:\n%s", got)
	}
	if strings.Contains(got, "v=spf1") {
		t.Fatalf("a string that is not v=oi4 was listed:\n%s", got)
	}
	if !strings.Contains(got, `\x1b`) {
		t.Fatalf("a control character was not quoted:\n%s", got)
	}
}
