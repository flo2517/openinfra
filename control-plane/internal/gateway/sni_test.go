package gateway

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
)

// clientHello returns the bytes a real crypto/tls client sends for a server name.
// The handshake is never completed, so no verification setting is involved. The
// curve list is the repository policy (ADR-048 section 2), which starts with the hybrid key share.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	return clientHelloFor(serverName)
}

func clientHelloFor(serverName string) []byte {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		tls.Client(client, &tls.Config{ServerName: serverName, CurvePreferences: pki.CurvePreferences()}).Handshake()
	}()
	buf := make([]byte, 16384)
	n, _ := server.Read(buf)
	return append([]byte(nil), buf[:n]...)
}

// readFrom runs ReadServerName on a pipe that carries raw bytes, then closes it.
func readFrom(t *testing.T, raw []byte) (string, []byte, error) {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		client.Write(raw)
		client.Close()
	}()
	return ReadServerName(server, time.Now().Add(2*time.Second))
}

func TestTheRealClientHelloNamesTheHost(t *testing.T) {
	raw := clientHello(t, "app.example.test")
	name, got, err := readFrom(t, raw)
	if err != nil || name != "app.example.test" {
		t.Fatalf("name = %q, %v; want app.example.test", name, err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("the bytes read must be replayable unchanged")
	}
}

func TestNonHandshakeRecordIsRefused(t *testing.T) {
	raw := clientHello(t, "a.example.test")
	raw[0] = 23 // application data
	if _, _, err := readFrom(t, raw); err != ErrNotClientHello {
		t.Fatalf("err = %v; want ErrNotClientHello", err)
	}
}

func TestOversizedRecordIsRefusedBeforeTheBodyIsRead(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		client.Write([]byte{22, 3, 1, 0x40, 0x01}) // 16385 bytes claimed; no body follows
	}()
	if _, _, err := ReadServerName(server, time.Now().Add(2*time.Second)); err != ErrHelloTooLarge {
		t.Fatalf("err = %v; want ErrHelloTooLarge", err)
	}
}

func TestADeadlineEndsASlowPeer(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	start := time.Now()
	if _, _, err := ReadServerName(server, time.Now().Add(50*time.Millisecond)); err == nil {
		t.Fatal("a peer that sends nothing must time out")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the deadline was not honoured")
	}
}

func TestTruncatedHelloIsMalformed(t *testing.T) {
	raw := clientHello(t, "a.example.test")
	cut := raw[:len(raw)-6]
	binary.BigEndian.PutUint16(cut[3:5], uint16(len(cut)-5))
	if _, _, err := readFrom(t, cut); err == nil {
		t.Fatal("a truncated ClientHello must be refused")
	}
}

// fixLengths rewrites the record and handshake lengths after a name change.
func fixLengths(raw []byte) {
	binary.BigEndian.PutUint16(raw[3:5], uint16(len(raw)-5))
	hl := len(raw) - 5 - 4
	raw[6] = byte(hl >> 16)
	raw[7] = byte(hl >> 8)
	raw[8] = byte(hl)
}

func TestUpperCaseIsLoweredAndATrailingDotIsRefused(t *testing.T) {
	raw := clientHello(t, "x.example.test")
	raw = bytes.Replace(raw, []byte("x.example.test"), []byte("A.Example.test"), 1)
	fixLengths(raw)
	name, _, err := readFrom(t, raw)
	if err != nil || name != "a.example.test" {
		t.Fatalf("name = %q, %v; want the lower-cased name", name, err)
	}

	raw = clientHello(t, "x.example.test")
	raw = bytes.Replace(raw, []byte("x.example.test"), []byte("a.example.test."), 1)
	fixLengths(raw)
	if _, _, err := readFrom(t, raw); err != ErrHostNameRefused && err != ErrHelloMalformed {
		t.Fatalf("a trailing dot: err = %v; want refused", err)
	}
}

// A post-quantum client (Go's default hello carries an X25519MLKEM768 key share)
// sends a larger ClientHello. It must still fit one record and parse.
func TestAPostQuantumClientHelloFitsOneRecord(t *testing.T) {
	raw := clientHello(t, "pq.example.test")
	if len(raw) <= 1000 {
		t.Fatalf("hello is %d bytes; expected a post-quantum key share", len(raw))
	}
	if n := int(binary.BigEndian.Uint16(raw[3:5])); n+5 != len(raw) || n > maxClientHelloRecord {
		t.Fatalf("record length %d does not match %d bytes read, or exceeds the cap", n, len(raw))
	}
	name, _, err := readFrom(t, raw)
	if err != nil || name != "pq.example.test" {
		t.Fatalf("name = %q, %v; want pq.example.test", name, err)
	}
	t.Logf("post-quantum ClientHello: %d bytes in one record", len(raw))
}

func TestTheTableMatchesExactlyOnly(t *testing.T) {
	table, err := NewNameTable(map[string]uint64{"app.example.test": 7})
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := table.Lookup("app.example.test"); !ok || v != 7 {
		t.Fatal("the exact name must match")
	}
	for _, name := range []string{"sub.app.example.test", "example.test", "APP.example.test"} {
		if _, ok := table.Lookup(name); ok {
			t.Fatalf("%q matched; only the exact name may", name)
		}
	}
	if _, err := NewNameTable(map[string]uint64{"Bad.example.test": 1}); err == nil {
		t.Fatal("a table name that is not plain must be refused")
	}
}

func TestPlainHostNameRules(t *testing.T) {
	ok := []string{"a", "a-b.example.test", "x1.y2"}
	bad := []string{"", ".a", "a.", "a..b", "A.b", "a_b.c", "a b", "é.example"}
	for _, n := range ok {
		if !plainHostName([]byte(n)) {
			t.Fatalf("%q must be plain", n)
		}
	}
	for _, n := range bad {
		if plainHostName([]byte(n)) {
			t.Fatalf("%q must not be plain", n)
		}
	}
}

// FuzzReadServerName: no input may panic, and any name that comes back is plain.
func FuzzReadServerName(f *testing.F) {
	f.Add(clientHelloFor("app.example.test"))
	f.Add([]byte{22, 3, 1, 0, 0})
	f.Add(handBuilt(sniExt(hostNameEntry("a.example.test")), sniExt(hostNameEntry("b.example.test")))) // SN3
	f.Add(handBuilt(sniExt(hostNameEntry("a.example.test"), hostNameEntry("b.example.test"))))         // SN3
	f.Fuzz(func(t *testing.T, raw []byte) {
		client, server := net.Pipe()
		defer server.Close()
		go func() {
			client.Write(raw)
			client.Close()
		}()
		name, _, err := ReadServerName(server, time.Now().Add(200*time.Millisecond))
		if err == nil && !plainHostName([]byte(name)) {
			t.Fatalf("returned a name that is not plain: %q", name)
		}
	})
}

// handBuilt builds a ClientHello from extension blocks, so a test can give it
// any extension list (SN3).
func handBuilt(exts ...[]byte) []byte {
	var block []byte
	for _, e := range exts {
		block = append(block, e...)
	}
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // no session id
	body = append(body, 0, 2, 0x13, 0x01)    // one cipher suite
	body = append(body, 1, 0)                // null compression
	body = append(body, byte(len(block)>>8), byte(len(block)))
	body = append(body, block...)
	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{recordTypeHandshake, 3, 1, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// sniExt is one server_name extension holding the given name entries.
func sniExt(entries ...[]byte) []byte {
	var list []byte
	for _, e := range entries {
		list = append(list, e...)
	}
	data := []byte{byte(len(list) >> 8), byte(len(list))}
	data = append(data, list...)
	ext := []byte{0, extServerName, byte(len(data) >> 8), byte(len(data))}
	return append(ext, data...)
}

// hostNameEntry is one host_name entry of a server_name list.
func hostNameEntry(name string) []byte {
	e := []byte{nameTypeHostName, byte(len(name) >> 8), byte(len(name))}
	return append(e, name...)
}

func TestAHandBuiltHelloNamesTheHost(t *testing.T) {
	raw := handBuilt(sniExt(hostNameEntry("a.example.test")))
	name, _, err := readFrom(t, raw)
	if err != nil || name != "a.example.test" {
		t.Fatalf("name = %q, %v; want a.example.test", name, err)
	}
}

// SN3: a second server_name extension is refused, whatever it says.
func TestTwoServerNameExtensionsAreRefused(t *testing.T) {
	raw := handBuilt(sniExt(hostNameEntry("a.example.test")), sniExt(hostNameEntry("b.example.test")))
	if _, _, err := readFrom(t, raw); err != ErrHelloMalformed {
		t.Fatalf("err = %v; want ErrHelloMalformed", err)
	}
}

// SN3: a second host name in one list is refused.
func TestTwoHostNamesAreRefused(t *testing.T) {
	raw := handBuilt(sniExt(hostNameEntry("a.example.test"), hostNameEntry("b.example.test")))
	if _, _, err := readFrom(t, raw); err != ErrHelloMalformed {
		t.Fatalf("err = %v; want ErrHelloMalformed", err)
	}
}
