package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/openinfra/network/internal/observationbatch"
)

// The metrics stream holds the Agent's tenant metrics, payload v1 (little-endian, as the Agent writes them):
//
//	sample: 1 | name_len u8 | name | value i64 | at_ms u64
//	alarm:  2 | name_len u8 | rule name | state u8 (0 firing, 1 resolved) | at_ms u64
//
// The Agent samples three counters. Storage, ingress and GPU are not sampled, so they are reported as not available.
const (
	metricKindSample = 1
	metricKindAlarm  = 2
)

// metricsSilentAfter is how long the newest metrics record may be old before the stream is reported as silent: the
// Agent samples once a minute, so three missed samples in a row are a stream that has stopped.
const metricsSilentAfter = 3 * time.Minute

// sampleNames are the counters the Agent writes as samples. A sample under any other name is malformed.
var sampleNames = map[string]bool{"cpu_ns_total": true, "memory_bytes": true, "egress_bytes_total": true}

// cumulativeNames are the samples that only grow while a container lives. memory_bytes is what is in use at that
// moment: it goes down in a healthy container.
var cumulativeNames = map[string]bool{"cpu_ns_total": true, "egress_bytes_total": true}

// metricCounters remembers the last value read for each cumulative counter of one stream, across batches. A sample
// carries no container label, so one session follows one container: a value lower than the last one means the
// container was replaced (ADR-053 §5), and the reader says so instead of treating it as a counter that went back.
type metricCounters struct {
	last map[string]int64
}

// metricLines decodes the metrics records of one batch. It is all or nothing: one malformed record refuses the batch,
// so none of its records is printed.
func metricLines(records []observationbatch.Record, counters *metricCounters) ([]string, error) {
	lines := make([]string, 0, len(records))
	for _, record := range records {
		line, err := metricLine(record.Payload)
		if err != nil {
			return nil, fmt.Errorf("metrics record at sequence %d is malformed: %w", record.Sequence, err)
		}
		if name, value, ok := sampleValue(record.Payload); ok && cumulativeNames[name] {
			if counters.last == nil {
				counters.last = map[string]int64{}
			}
			if prev, seen := counters.last[name]; seen && value < prev {
				line += " (lower than the last sample: a new container)"
			}
			counters.last[name] = value
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// sampleValue returns the counter and value of a sample payload, when the payload is one. It is called only after
// metricLine accepted the payload, so the layout is known to be right.
func sampleValue(payload []byte) (string, int64, bool) {
	if len(payload) < 2 || payload[0] != metricKindSample {
		return "", 0, false
	}
	n := int(payload[1])
	if len(payload) < 2+n+8 {
		return "", 0, false
	}
	name := string(payload[2 : 2+n])
	return name, int64(binary.LittleEndian.Uint64(payload[2+n : 2+n+8])), true
}

// metricLine decodes one metrics payload into the line the reader prints. Any byte beyond the record is an error.
func metricLine(payload []byte) (string, error) {
	r := metricReader{buf: payload}
	kind, err := r.byte()
	if err != nil {
		return "", err
	}
	nameLen, err := r.byte()
	if err != nil {
		return "", err
	}
	if nameLen == 0 {
		return "", errors.New("empty name")
	}
	nameBytes, err := r.take(int(nameLen))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(nameBytes) {
		return "", errors.New("name is not UTF-8")
	}
	name := string(nameBytes)
	for _, c := range name {
		if !unicode.IsPrint(c) || unicode.IsSpace(c) {
			return "", errors.New("name has a character that does not print, or a space")
		}
	}
	var line string
	switch kind {
	case metricKindSample:
		if !sampleNames[name] {
			return "", fmt.Errorf("%q is not a sampled counter", name)
		}
		raw, err := r.take(8)
		if err != nil {
			return "", err
		}
		value := int64(binary.LittleEndian.Uint64(raw))
		if value < 0 {
			return "", fmt.Errorf("%s is negative: a counter is never below zero", name)
		}
		at, err := r.millis()
		if err != nil {
			return "", err
		}
		line = fmt.Sprintf("%s=%d at %s", name, value, at)
	case metricKindAlarm:
		state, err := r.byte()
		if err != nil {
			return "", err
		}
		var word string
		switch state {
		case 0:
			word = "firing"
		case 1:
			word = "resolved"
		default:
			return "", fmt.Errorf("alarm state %d is neither firing nor resolved", state)
		}
		at, err := r.millis()
		if err != nil {
			return "", err
		}
		line = fmt.Sprintf("alarm %s %s at %s", name, word, at)
	default:
		return "", fmt.Errorf("unknown metrics kind %d", kind)
	}
	if len(r.buf) != 0 {
		return "", errors.New("bytes after the record")
	}
	return line, nil
}

// metricsReport tells the reader what the metrics stream holds: the counters that are not sampled, and whether the
// newest sample is too old. last is the time of the newest verified record, when hasRecords is set.
func metricsReport(report io.Writer, hasRecords bool, now, last time.Time) {
	fmt.Fprintln(report, "storage, ingress and GPU: not available (the Agent does not sample them)")
	fmt.Fprintln(report, "one session follows one container: a lease's second workload is not sampled, and a total lower than the last one is a new container")
	switch {
	case !hasRecords:
		fmt.Fprintln(report, "no metrics sample has been read yet")
	case now.Sub(last) > metricsSilentAfter:
		fmt.Fprintf(report, "no metrics sample for %s: the metrics stream has gone silent\n", now.Sub(last).Round(time.Second))
	}
}

type metricReader struct{ buf []byte }

func (r *metricReader) byte() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *metricReader) take(n int) ([]byte, error) {
	if n > len(r.buf) {
		return nil, errors.New("the record is cut short")
	}
	out := r.buf[:n]
	r.buf = r.buf[n:]
	return out, nil
}

// millis reads an at_ms field and formats it as an RFC 3339 time in UTC. A value past the range of a time is refused.
func (r *metricReader) millis() (string, error) {
	raw, err := r.take(8)
	if err != nil {
		return "", err
	}
	ms := binary.LittleEndian.Uint64(raw)
	if ms > uint64(math.MaxInt64/int64(time.Millisecond)) {
		return "", errors.New("the time is out of range")
	}
	return time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339), nil
}
