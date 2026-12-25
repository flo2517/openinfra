package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// metricSample is a v1 sample record: 1 | name_len | name | value i64 LE | at_ms u64 LE.
func metricSample(name string, value int64, atMs uint64) []byte {
	out := []byte{metricKindSample, byte(len(name))}
	out = append(out, name...)
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], uint64(value))
	out = append(out, v[:]...)
	var at [8]byte
	binary.LittleEndian.PutUint64(at[:], atMs)
	return append(out, at[:]...)
}

// metricAlarm is a v1 alarm record: 2 | name_len | rule name | state u8 | at_ms u64 LE.
func metricAlarm(rule string, state byte, atMs uint64) []byte {
	out := []byte{metricKindAlarm, byte(len(rule))}
	out = append(out, rule...)
	out = append(out, state)
	var at [8]byte
	binary.LittleEndian.PutUint64(at[:], atMs)
	return append(out, at[:]...)
}

// 1700000000000 ms is 2023-11-14T22:13:20Z.
const fixedAt = 1700000000000

func TestMetricLineDecodesFixedVectors(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
		want    string
	}{
		{"cpu sample", metricSample("cpu_ns_total", 1234, fixedAt), "cpu_ns_total=1234 at 2023-11-14T22:13:20Z"},
		{"memory sample", metricSample("memory_bytes", 1048576, fixedAt), "memory_bytes=1048576 at 2023-11-14T22:13:20Z"},
		{"egress zero", metricSample("egress_bytes_total", 0, fixedAt), "egress_bytes_total=0 at 2023-11-14T22:13:20Z"},
		{"alarm firing", metricAlarm("cpu_high", 0, fixedAt), "alarm cpu_high firing at 2023-11-14T22:13:20Z"},
		{"alarm resolved", metricAlarm("cpu_high", 1, fixedAt), "alarm cpu_high resolved at 2023-11-14T22:13:20Z"},
	}
	for _, c := range cases {
		got, err := metricLine(c.payload)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Fatalf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMetricLineRefusesMalformedRecords(t *testing.T) {
	good := metricSample("cpu_ns_total", 5, fixedAt)
	negative := metricSample("cpu_ns_total", -1, fixedAt)
	farFuture := metricSample("cpu_ns_total", 5, 1<<63)
	badState := metricAlarm("cpu_high", 2, fixedAt)
	cases := []struct {
		name    string
		payload []byte
	}{
		{"empty", nil},
		{"unknown kind", append([]byte{3}, good[1:]...)},
		{"name not sampled", metricSample("storage_bytes", 5, fixedAt)},
		{"negative counter", negative},
		{"empty name", []byte{metricKindSample, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"space in name", metricAlarm("cpu high", 0, fixedAt)},
		{"control character in name", metricAlarm("cpu\nhigh", 0, fixedAt)},
		{"name not UTF-8", append([]byte{metricKindAlarm, 2, 0xff, 0xfe, 0}, make([]byte, 8)...)},
		{"unknown alarm state", badState},
		{"time out of range", farFuture},
		{"truncated value", good[:len(good)-9]},
		{"trailing byte", append(append([]byte{}, good...), 0)},
	}
	for _, c := range cases {
		if got, err := metricLine(c.payload); err == nil {
			t.Fatalf("%s: a malformed record was read as %q", c.name, got)
		}
	}
}

func TestMetricLinesRefusesTheWholeBatch(t *testing.T) {
	records := []observationbatch.Record{
		{Sequence: 1, Payload: metricSample("cpu_ns_total", 1, fixedAt)},
		{Sequence: 2, Payload: metricSample("cpu_ns_total", -2, fixedAt)},
		{Sequence: 3, Payload: metricSample("memory_bytes", 3, fixedAt)},
	}
	lines, err := metricLines(records, &metricCounters{})
	if err == nil {
		t.Fatal("a batch with a malformed record was read")
	}
	if lines != nil {
		t.Fatalf("lines of a refused batch were returned: %q", lines)
	}
	if !strings.Contains(err.Error(), "sequence 2") {
		t.Fatalf("the error does not name the record: %v", err)
	}
	ok, err := metricLines(records[:1], &metricCounters{})
	if err != nil || len(ok) != 1 || ok[0] != "cpu_ns_total=1 at 2023-11-14T22:13:20Z" {
		t.Fatalf("a good batch: %q, %v", ok, err)
	}
}

func TestMetricsReportNamesSilenceAndUnsampledCounters(t *testing.T) {
	last := time.UnixMilli(fixedAt)
	var buf bytes.Buffer
	metricsReport(&buf, true, last.Add(metricsSilentAfter), last)
	if !strings.Contains(buf.String(), "storage, ingress and GPU: not available") {
		t.Fatalf("the unsampled counters are not named: %q", buf.String())
	}
	if strings.Contains(buf.String(), "silent") {
		t.Fatalf("a stream exactly at the limit is called silent: %q", buf.String())
	}

	buf.Reset()
	metricsReport(&buf, true, last.Add(metricsSilentAfter+time.Second), last)
	if !strings.Contains(buf.String(), "the metrics stream has gone silent") {
		t.Fatalf("a stream past the limit is not called silent: %q", buf.String())
	}

	buf.Reset()
	metricsReport(&buf, false, last, time.Time{})
	if !strings.Contains(buf.String(), "no metrics sample has been read yet") {
		t.Fatalf("an empty stream is not said to be empty: %q", buf.String())
	}
}

func TestMetricsStreamNames(t *testing.T) {
	stream, err := logStream("metrics")
	if err != nil || stream != observationbatch.StreamMetrics {
		t.Fatalf("--stream metrics: %v, %v", stream, err)
	}
	label, err := streamLabel(observationbatch.StreamMetrics)
	if err != nil || label != "metrics" {
		t.Fatalf("label of the metrics stream: %q, %v", label, err)
	}
	if _, err := logStream("ingress"); err == nil {
		t.Fatal("--stream ingress was accepted")
	}
}

func TestRetryCommandRepeatsOnlyANonDefaultStreams(t *testing.T) {
	if got := retryStreams(tenantobjects.WriteStreamStderr | tenantobjects.WriteStreamStdout); got != "" {
		t.Fatalf("the default is repeated: %q", got)
	}
	with := logsGrantRetryCommand(7, logsGrantRetry{logKey: "k", chain: "c", mailboxes: "m", dayBytes: 1, totalBytes: 2, streams: retryStreams(grantStreams(0) | tenantobjects.WriteStreamMetrics)})
	if !strings.Contains(with, "--streams stdout,stderr,metrics") {
		t.Fatalf("the retry drops metrics: %s", with)
	}
	without := logsGrantRetryCommand(7, logsGrantRetry{logKey: "k", chain: "c", mailboxes: "m", dayBytes: 1, totalBytes: 2})
	if strings.Contains(without, "--streams") {
		t.Fatalf("the default retry names streams: %s", without)
	}
}

func TestAGrantCoversMetricsOnlyWhenAskedFor(t *testing.T) {
	if got := grantStreams(0); got != tenantobjects.WriteStreamStdout|tenantobjects.WriteStreamStderr {
		t.Fatalf("an empty mask is not stdout and stderr: %d", got)
	}
	asked := tenantobjects.WriteStreamStdout | tenantobjects.WriteStreamMetrics
	if got := grantStreams(asked); got != asked {
		t.Fatalf("the mask asked for is changed: %d", got)
	}
	if mask, err := parseStreams("stdout,stderr"); err != nil || mask&tenantobjects.WriteStreamMetrics != 0 {
		t.Fatalf("the default --streams covers metrics: %d, %v", mask, err)
	}
}

func TestAReplacedContainerIsSaidSoAcrossBatches(t *testing.T) {
	var counters metricCounters
	first := []observationbatch.Record{{Sequence: 1, Payload: metricSample("cpu_ns_total", 500, fixedAt)}}
	if _, err := metricLines(first, &counters); err != nil {
		t.Fatal(err)
	}
	// A value equal to the last one is not a new container.
	same := []observationbatch.Record{{Sequence: 2, Payload: metricSample("cpu_ns_total", 500, fixedAt)}}
	lines, err := metricLines(same, &counters)
	if err != nil || strings.Contains(lines[0], "new container") {
		t.Fatalf("an equal value is called a new container: %q, %v", lines, err)
	}
	// A lower value in the next batch is a replacement; another counter keeps its own last value.
	back := []observationbatch.Record{
		{Sequence: 3, Payload: metricSample("cpu_ns_total", 40, fixedAt)},
		{Sequence: 4, Payload: metricSample("memory_bytes", 10, fixedAt)},
	}
	lines, err = metricLines(back, &counters)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lines[0], "(lower than the last sample: a new container)") {
		t.Fatalf("the replaced container is not said so: %q", lines[0])
	}
	if strings.Contains(lines[1], "new container") {
		t.Fatalf("a first memory sample is called a new container: %q", lines[1])
	}
	// Memory in use goes down in a healthy container: a lower value says nothing about the container.
	lower := []observationbatch.Record{{Sequence: 5, Payload: metricSample("memory_bytes", 4, fixedAt)}}
	lines, err = metricLines(lower, &counters)
	if err != nil || strings.Contains(lines[0], "new container") {
		t.Fatalf("less memory in use is called a new container: %q, %v", lines, err)
	}
}

func TestMetricsAreRefusedWhenTheyWouldUseUpTheLogsLimits(t *testing.T) {
	const week = 7 * 24 * 60 * 60 / logGrantBlockSeconds
	all := grantStreams(0) | tenantobjects.WriteStreamMetrics
	for _, c := range []struct {
		name       string
		mask       uint8
		day, total uint64
		refused    bool
	}{
		{"no metrics, small limits", grantStreams(0), 1, 1, false},
		{"room for both", all, 50_000_000, 350_000_000, false},
		{"the day limit is below a day of metrics", all, 10_000_000, 350_000_000, true},
		{"the total runs out before the lease ends", all, 50_000_000, 50_000_000, true},
	} {
		var note bytes.Buffer
		err := checkMetricsRoom(c.mask, c.day, c.total, week, &note)
		if (err != nil) != c.refused {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.name == "room for both" && !strings.Contains(note.String(), "13 MB a day, 91 MB until the lease ends") {
			t.Errorf("the cost is not said: %q", note.String())
		}
	}
}

// The provider writes one batch and one head a minute. This keeps the stated cost at or above their real sizes.
func TestTheStatedMetricsCostCoversABatchAndAHeadAMinute(t *testing.T) {
	f := newWholeFixture(t, 100)
	batch, sealed := f.metricsBatch("n1:1")
	head := f.head(f.key, observationbatch.StreamMetrics, 90, 2, observationbatch.Link(sealed), false, "n1:1")
	day := (len(batch.Versions[0].Data) + len(head.Versions[0].Data)) * 24 * 60
	if day > metricsBytesPerDay || day < metricsBytesPerDay/2 {
		t.Fatalf("a day of metrics is %d bytes, stated %d", day, metricsBytesPerDay)
	}
}

func TestACopyForOtherStreamsIsNotSentAgain(t *testing.T) {
	p := testPlan(t, []string{"http://127.0.0.1:1"})
	_ = issueLogGrant(context.Background(), p) // the copy is saved before the refused PUT
	asked := grantStreams(0) | tenantobjects.WriteStreamMetrics
	var note bytes.Buffer
	if err := checkCopyStreams(p.CopyPath, true, grantStreams(0), &note); err != nil {
		t.Fatalf("the same streams are refused: %v", err)
	}
	if err := checkCopyStreams(p.CopyPath, true, asked, &note); err == nil {
		t.Fatal("a grant without metrics would be sent again as one with metrics")
	}
	if err := checkCopyStreams(p.CopyPath, false, asked, &note); err != nil || !strings.Contains(note.String(), "covers stdout,stderr; the new one covers stdout,stderr,metrics") {
		t.Fatalf("a renewal does not say what changes: %q, %v", note.String(), err)
	}
}

func TestSubmitRefusesAWrongLogStreamBeforeAnythingIsPaid(t *testing.T) {
	t.Setenv("OPENINFRA_TENANT_LOGS_ENABLED", "true")
	// No wallet and no chain behind these flags: a check made after the payment would fail on them first.
	err := run([]string{"submit", "--wallet", "/nonexistent", "--chain", "http://127.0.0.1:1", "--mailboxes", "http://127.0.0.1:1",
		"--image", "example.com/a@sha256:" + strings.Repeat("a", 64), "--cpu-millicores", "100", "--ram-mb", "64", "--storage-gb", "1",
		"--duration-blocks", "100", "--logs", "--log-day-bytes", "1", "--log-total-bytes", "1", "--log-streams", "stdout,metric"})
	if err == nil || !strings.Contains(err.Error(), "--log-streams") {
		t.Fatalf("a wrong stream name is not refused first: %v", err)
	}
}

// metricsBatch is one sample as the Agent sends it: three records in a batch, sequences 0 to 2.
func (f *wholeFixture) metricsBatch(nodes ...string) (namedContents, observationbatch.Sealed) {
	f.t.Helper()
	var records []observationbatch.Record
	for i, name := range []string{"cpu_ns_total", "memory_bytes", "egress_bytes_total"} {
		records = append(records, observationbatch.Record{Sequence: uint64(i), ReceivedAtMs: fixedAt, Payload: metricSample(name, 5, fixedAt)})
	}
	h := observationbatch.Header{LeaseID: 7, Stream: observationbatch.StreamMetrics, LastSequence: 2, Segment: observationbatch.Segment{ID: f.seg}}
	sealed, err := observationbatch.Seal(f.recipient, f.genesis, f.key, h, [32]byte{}, records, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	blob, err := observationbatch.MarshalSealed(sealed)
	if err != nil {
		f.t.Fatal(err)
	}
	name := fmt.Sprintf("observation/7/metrics/%x/%020d.sealed", f.seg, 0)
	return namedContents{Name: name, Versions: []version{{Data: blob, Nodes: nodes}}}, sealed
}

// `logs --lease` is the reader of what the provider writes under a grant: it reads metrics when asked.
func TestTheLeaseReaderReadsTheMetricsStream(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.metricsBatch("n1:1")
	h := f.head(f.key, observationbatch.StreamMetrics, 90, 2, observationbatch.Link(sealed), false, "n1:1")
	contents := leaseContents{Names: []namedContents{b, h}}
	if _, err := f.sigs(false).checkStreams(contents, nil, observationbatch.StreamMetrics); err != nil {
		t.Fatal(err)
	}
	if p := f.point(observationbatch.StreamMetrics); p == nil || p.LastSequence != 2 || p.HeadHeight != 90 {
		t.Fatalf("the metrics stream was not read: %+v", p)
	}
	if err := runLogsLease([]string{"--lease", "7", "--stream", "ingress"}); err == nil || strings.Contains(err.Error(), "not defined") {
		t.Fatalf("logs --lease does not take --stream: %v", err)
	}
}

func TestMetricsReportNamesTheSessionLimit(t *testing.T) {
	var buf bytes.Buffer
	metricsReport(&buf, false, time.Time{}, time.Time{})
	if !strings.Contains(buf.String(), "a lease's second workload is not sampled") {
		t.Fatalf("the one-container limit is not in the report: %q", buf.String())
	}
}
