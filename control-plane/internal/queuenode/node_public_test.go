package queuenode

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/pki"
)

// QG123: a listen address beyond loopback is refused unless the separate option is set, even with TLS.
func TestPublicListenNeedsItsOwnOption(t *testing.T) {
	tlsCfg := &tls.Config{CurvePreferences: pki.CurvePreferences()}
	cases := []struct {
		name string
		cfg  Config
		want error
	}{
		{"loopback needs nothing", Config{ListenAddr: "127.0.0.1:0"}, nil},
		{"public address, TLS but no option", Config{ListenAddr: "192.0.2.2:9400", TLS: tlsCfg}, ErrNotLoopback},
		{"public address, option but no TLS", Config{ListenAddr: "192.0.2.2:9400", PublicListen: true}, ErrNotLoopback},
		{"public address, option and TLS", Config{ListenAddr: "192.0.2.2:9400", PublicListen: true, TLS: tlsCfg}, nil},
	}
	for _, c := range cases {
		if err := checkListenAddr(c.cfg); !errors.Is(err, c.want) && err != c.want {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}
