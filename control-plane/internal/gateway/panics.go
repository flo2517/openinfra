package gateway

import (
	"net"
	"runtime/debug"
	"sync/atomic"
)

// panicLog contains the panics of a listener's connections, so that one connection cannot end
// the process and every other site with it.
type panicLog struct {
	count atomic.Uint64
	lines *refusalLog
}

// contain is deferred at the top of every goroutine that serves a connection. It stops a panic
// there, counts it, writes where it happened (one line a minute, then a count) and closes the
// connection's ends.
func (p *panicLog) contain(conns ...net.Conn) {
	r := recover()
	if r == nil {
		return
	}
	p.count.Add(1)
	for _, c := range conns {
		_ = c.Close()
	}
	p.lines.Logf("panic", "gateway: ALERT: a connection ended in a panic, the others go on: %v\n%s", r, debug.Stack())
}
