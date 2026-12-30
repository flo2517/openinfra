package gateway

import "time"

// sniWindow is one second of new connections, counted from its start.
type sniWindow struct {
	start time.Time
	count int
}

// admitNew counts a new connection against the listener's per-second limits, in total and per
// source. A refused attempt is closed before a byte is read. An attempt refused by its source's
// rate counts only against that source.
func (l *SNIListener) admitNew(src string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.srcNew[src]
	if w == nil || now.Sub(w.start) >= time.Second {
		if len(l.srcNew) > 10000 {
			l.srcNew = map[string]*sniWindow{} // bounded memory; a reset loosens the per-source count for one second
		}
		w = &sniWindow{start: now}
		l.srcNew[src] = w
	}
	w.count++
	if w.count > l.cfg.MaxNewPerSecondPerSource {
		return false
	}
	if now.Sub(l.totalNew.start) >= time.Second {
		l.totalNew = sniWindow{start: now}
	}
	if l.totalNew.count >= l.cfg.MaxNewPerSecond {
		return false
	}
	l.totalNew.count++
	return true
}
