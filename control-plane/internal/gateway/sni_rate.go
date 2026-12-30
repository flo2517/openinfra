package gateway

import "time"

// sniWindow is one second of new connections, counted from its start.
type sniWindow struct {
	start time.Time
	count int
}

// maxRateKeys bounds the memory of the per-source counts. A reset loosens them for one second;
// the total still holds.
const maxRateKeys = 10000

// countIn counts one attempt of key in its present second and returns the count.
func countIn(m map[string]*sniWindow, key string, now time.Time) int {
	w := m[key]
	if w == nil || now.Sub(w.start) >= time.Second {
		if len(m) > maxRateKeys {
			clear(m)
		}
		w = &sniWindow{start: now}
		m[key] = w
	}
	w.count++
	return w.count
}

// admitNew counts a new connection against the listener's per-second limits: per source, per IPv6
// /48 and in total. A refused attempt is closed before a byte is read. An attempt refused by its
// source's or its /48's rate does not count against the total.
func (l *SNIListener) admitNew(src string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if countIn(l.srcNew, src, now) > l.cfg.MaxNewPerSecondPerSource {
		return false
	}
	// For IPv4 the wide key is the source itself, already counted.
	if wide := wideKey(src); wide != src && countIn(l.wideNew, wide, now) > l.cfg.MaxNewPerSecondPerWidePrefix {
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
