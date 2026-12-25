package main

import (
	"errors"
	"testing"
)

// A handshake cut while HTTPS_PROXY is set names the proxy; without the variable, or for another error, nothing is added.
func TestProxyHintNamesTheProxyOnACutHandshake(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("https_proxy", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	cut := errors.New("transport: authentication handshake failed: connection reset by peer")
	if got := proxyHint(cut); got == "" {
		t.Fatal("a cut handshake through a proxy named no proxy")
	}
	if got := proxyHint(errors.New("certificate refused")); got != "" {
		t.Fatalf("an unrelated error got a proxy hint: %q", got)
	}
	refused := errors.New("transport: authentication handshake failed: queuetls: peer refused: signature does not verify under the provider's current key")
	if got := proxyHint(refused); got != "" {
		t.Fatalf("a certificate refusal was blamed on the proxy: %q", got)
	}
	t.Setenv("HTTPS_PROXY", "")
	if got := proxyHint(cut); got != "" {
		t.Fatalf("no proxy is set but a hint was added: %q", got)
	}
}
