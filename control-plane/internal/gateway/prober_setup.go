package gateway

import (
	"errors"
	"time"
)

// NewProberFor returns the endpoint prober for gw, with the gateway's own addresses taken
// as gw was built (the same rule RouteBuilder uses). allowLoopback is the dev switch.
func NewProberFor(gw *Gateway, now func() time.Time, allowLoopback bool) (*Prober, error) {
	if gw == nil || !gw.fromNew {
		return nil, ErrGatewayNotBuilt
	}
	own, err := buildOwn(gw.cfg, readInterfaces)
	if err != nil {
		return nil, errors.New("gateway prober: " + err.Error())
	}
	return NewProber(now, allowLoopback, own), nil
}
