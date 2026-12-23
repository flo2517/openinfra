package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/internal/providerkey"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// runLogs reads a lease's sealed log batches from a directory of *.sealed files,
// verifies them, and prints the records of one stream. It reports the verified
// coverage and never claims the log is complete (ADR-053 Amendment 4).
func runLogs(args []string) error {
	flags := flag.NewFlagSet("tenantctl logs", flag.ContinueOnError)
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint, or a comma-separated list tried in order")
	trustRPC := flags.Bool("trust-rpc", false, "accept an RPC endpoint that is not HTTPS (see checkChainTrust)")
	leaseID := flags.Uint64("lease-id", 0, "the lease whose logs to read")
	batchesDir := flags.String("batches", "", "directory of sealed batch files (*.sealed) from the sink")
	statementPath := flags.String("statement", "", "the provider's key statement file")
	pinPath := flags.String("pin", "", "the file that pins each provider's composite key per chain, on first use")
	keystorePath := flags.String("observation-keystore", "", "the tenant's observation keystore (tenantctl keystore observation)")
	streamName := flags.String("stream", "stdout", "stdout or stderr")
	acceptChangedKey := flags.Bool("accept-changed-key", false, "accept a provider key that differs from the pinned one (only after a rotation you expect)")
	fromStorage := flags.Bool("from-storage", false, "read the batches from the tenant's decentralized object store instead of --batches")
	index := flags.String("index", "", "the tenant's object index (with --from-storage)")
	root := flags.String("root", "", "the tenant's secrets root file (with --from-storage)")
	key := flags.String("key", "", "the wallet seed file, for the storage client key (with --from-storage)")
	acceptLaterStart := flags.Bool("accept-later-start", false, "accept that the stream now starts later, e.g. after retention removed its old batches (shorter or re-sealed streams still alert). For a single read by a person, not for scripts: it moves the remembered start")
	acceptFork := flags.String("accept-fork", "", "accept named forks, comma-separated, each <sequence>:<segment>:<segment> (SG6). A named fork is reported with both branches; its records are not printed yet")
	raw := flags.Bool("raw", false, "print payload control bytes as they are (default: escaped, so a payload cannot forge or hide a report line)")
	strict := flags.Bool("strict", false, "exit 3 when a gap is declared, 4 when the stream has no closing record (for scripts)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *chainRPC == "" || *leaseID == 0 || *statementPath == "" || *pinPath == "" || *keystorePath == "" {
		return errors.New("missing required flags: --chain, --lease-id, --statement, --pin, --observation-keystore")
	}
	if *fromStorage == (*batchesDir != "") {
		return errors.New("give exactly one of --batches (a directory) or --from-storage")
	}
	if *fromStorage && (*index == "" || *root == "" || *key == "") {
		return errors.New("--from-storage needs --index, --root and --key")
	}
	stream, err := logStream(*streamName)
	if err != nil {
		return err
	}
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Reads only: the client never signs, so a zero seed stands in (as in status).
	client, err := tenantclient.NewFailoverClient(endpoints, make([]byte, tenantkeystore.SeedLen), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return fmt.Errorf("chain client: %w", err)
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	lease, found, err := client.Lease(ctx, *leaseID)
	if err != nil {
		return fmt.Errorf("read lease %d: %w", *leaseID, err)
	}
	if !found {
		return fmt.Errorf("lease %d is not on this chain", *leaseID)
	}
	chainKey, found, err := client.ProviderEd25519(ctx, lease.Provider)
	if err != nil {
		return fmt.Errorf("read the provider's key: %w", err)
	}
	if !found {
		return fmt.Errorf("provider of lease %d is not registered on this chain", *leaseID)
	}

	statementBlob, err := os.ReadFile(*statementPath)
	if err != nil {
		return fmt.Errorf("read the key statement: %w", err)
	}
	statement, err := providerkey.Decode(statementBlob)
	if err != nil {
		return err
	}
	composite, err := providerkey.Verify(statement, chainKey, genesis)
	if err != nil {
		return fmt.Errorf("key statement: %w", err)
	}
	if err := providerkey.CheckPin(*pinPath, genesis, lease.Provider[:], composite, *acceptChangedKey); err != nil {
		return err
	}

	observationKey, err := loadObservationKey(*keystorePath)
	if err != nil {
		return err
	}

	dir := *batchesDir
	if *fromStorage {
		dir, err = fetchObservationObjects(ctx, endpoints[0], *index, *root, *key, *leaseID, *streamName, *trustRPC)
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
	}
	var consents []ForkConsent
	for _, text := range strings.Split(*acceptFork, ",") {
		if strings.TrimSpace(text) == "" {
			continue
		}
		c, err := parseForkConsent(strings.TrimSpace(text))
		if err != nil {
			return err
		}
		consents = append(consents, c)
	}
	batches, forks, err := readSealedBatchesConsent(dir, *leaseID, stream, consents)
	if err != nil {
		return err
	}
	if len(forks) > 0 {
		reportForks(os.Stderr, forks)
		return errors.New("the stream forks, and the records of a forked stream are not printed yet: nothing is shown as complete")
	}
	report, err := reportVerifiedLogs(os.Stdout, os.Stderr, observationKey, genesis, composite, batches, time.Now(), *raw)
	if err != nil {
		return err
	}
	heads, refusedHeads, err := readHeads(dir, *leaseID, stream, composite)
	if err != nil {
		return err
	}
	finalized, err := queueregistry.NewChainReader(queueregistry.NewHTTPRPC(endpoints[0]), "").FinalizedHeight()
	if err != nil {
		return fmt.Errorf("read the finalized height: %w", err)
	}
	reportHeads(os.Stderr, heads, refusedHeads, report, finalized)
	if err := applyProgress(progressPath(*pinPath), genesis, *leaseID, *streamName, report, *acceptLaterStart, os.Stderr); err != nil {
		return err
	}
	if *strict {
		return report.strictError()
	}
	return nil
}

// logReport is what the reader knows about a stream after reading it.
type logReport struct {
	// Gaps are the ranges every verified batch declared as not recorded, in order.
	Gaps []observationbatch.Gap
	// Spans are the verified batches, with their links, for the progress check.
	Spans []linkSpan
	// Started, From and Last are the verified range: the first and last verified sequence.
	Started bool
	From    uint64
	Last    uint64
	// ClosingRecord is whether the stream says it ended. The batch format has no
	// closing record yet (ADR-053 Amendment 4), so it is always false.
	ClosingRecord bool
}

// exitCodeError lets a script tell the reasons apart: 3 for a declared gap, 4 for a
// stream with no closing record.
type exitCodeError struct {
	code int
	msg  string
}

func (e exitCodeError) Error() string { return e.msg }

// strictError is nil only when the stream is complete: no gap and a closing record.
func (r logReport) strictError() error {
	if len(r.Gaps) > 0 {
		return exitCodeError{code: 3, msg: fmt.Sprintf("%d declared gap(s) in the stream", len(r.Gaps))}
	}
	if !r.ClosingRecord {
		return exitCodeError{code: 4, msg: "the stream has no closing record, so it is not complete"}
	}
	return nil
}

// printVerifiedLogs opens the batches in order, prints the records, and reports the
// verified coverage. A break stops the read: the batches after it are not shown.
func printVerifiedLogs(out io.Writer, key *hybridkem.PrivateKey, genesis [32]byte, signer []byte, batches []observationbatch.Sealed, now time.Time) error {
	_, err := reportVerifiedLogs(out, out, key, genesis, signer, batches, now, false)
	return err
}

// reportVerifiedLogs writes the records to out and the report to report (stderr in the
// CLI, so a payload's own text cannot pose as a report line). Payload control bytes are
// escaped unless raw is set. It returns what it found about the stream: its declared gaps
// and whether it has a closing record.
func reportVerifiedLogs(out, report io.Writer, key *hybridkem.PrivateKey, genesis [32]byte, signer []byte, batches []observationbatch.Sealed, now time.Time, raw bool) (logReport, error) {
	var chain observationbatch.Chain
	var breakErr error
	var found logReport
	for _, sealed := range batches {
		// Advance a copy, and keep it only when the batch also covers its range exactly.
		trial := chain
		opened, err := trial.Accept(key, genesis, signer, sealed)
		if err != nil {
			breakErr = fmt.Errorf("batch starting at sequence %d: %w", sealed.Header.FirstSequence, err)
			break
		}
		if err := checkCoverage(opened.Header, opened.Records, opened.Gaps); err != nil {
			breakErr = fmt.Errorf("batch starting at sequence %d: %w", sealed.Header.FirstSequence, err)
			break
		}
		chain = trial
		found.Spans = append(found.Spans, linkSpan{First: opened.Header.FirstSequence, Last: opened.Header.LastSequence, Link: observationbatch.Link(sealed)})
		for _, record := range opened.Records {
			fmt.Fprintf(out, "%d\t%s\n", record.Sequence, payloadText(record.Payload, raw))
		}
		for _, gap := range opened.Gaps {
			found.Gaps = append(found.Gaps, gap)
			fmt.Fprintf(report, "declared gap: sequences %d through %d were not recorded (%d records, %d bytes dropped)\n",
				gap.FirstSequence, gap.LastSequence, gap.DroppedRecords, gap.DroppedBytes)
		}
	}
	from, fromStart, started := chain.Coverage()
	last, receivedAtMs, hasRecords := chain.Verified()
	found.Started, found.From, found.Last = started, from, last
	switch {
	case !started:
		fmt.Fprintln(report, "no batch verified: nothing is known about this stream")
	case fromStart:
		fmt.Fprintf(report, "verified from sequence %d through %d\n", from, last)
	default:
		fmt.Fprintf(report, "verified from sequence %d, nothing known before it, through %d\n", from, last)
	}
	if hasRecords {
		age := now.Sub(time.UnixMilli(int64(receivedAtMs))).Round(time.Second)
		fmt.Fprintf(report, "last verified record was received %s ago; the log is not claimed to be complete\n", age)
	}
	if breakErr == nil {
		// The format has no closing record yet: the stream ends without one, and
		// the reader does not show it as complete.
		fmt.Fprintln(report, "no closing record: the stream ends without one, so it is not shown as complete")
	}
	return found, breakErr
}

// payloadText returns the payload with control characters escaped (raw leaves it as is):
// a newline or an escape sequence in a payload then cannot start a line of its own.
func payloadText(payload []byte, raw bool) string {
	if raw {
		return string(payload)
	}
	var b strings.Builder
	for len(payload) > 0 {
		r, size := utf8.DecodeRune(payload)
		if (r == utf8.RuneError && size == 1) || unicode.IsControl(r) {
			fmt.Fprintf(&b, "\\x%02x", payload[0])
			payload = payload[1:]
			continue
		}
		b.Write(payload[:size])
		payload = payload[size:]
	}
	return b.String()
}

// checkCoverage refuses a batch whose records and declared gaps do not cover its header
// range exactly once, in order. The provider numbers the records, so this keeps the
// report honest when the Agent has a fault; it is not a defence against a provider.
func checkCoverage(h observationbatch.Header, records []observationbatch.Record, gaps []observationbatch.Gap) error {
	type span struct{ first, last uint64 }
	spans := make([]span, 0, len(records)+len(gaps))
	for _, r := range records {
		spans = append(spans, span{r.Sequence, r.Sequence})
	}
	for _, g := range gaps {
		if g.LastSequence < g.FirstSequence {
			return fmt.Errorf("gap %d..%d is empty", g.FirstSequence, g.LastSequence)
		}
		spans = append(spans, span{g.FirstSequence, g.LastSequence})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].first < spans[j].first })
	next := h.FirstSequence
	for _, sp := range spans {
		if sp.first != next {
			return fmt.Errorf("sequence %d is neither a record nor a declared gap", next)
		}
		if sp.last < sp.first || sp.last > h.LastSequence {
			return fmt.Errorf("sequences %d through %d are outside the batch's range", sp.first, sp.last)
		}
		next = sp.last + 1
	}
	if next != h.LastSequence+1 {
		return fmt.Errorf("the batch's range ends at %d, but its contents stop at %d", h.LastSequence, next-1)
	}
	return nil
}

// readSealedBatches reads the lease's batches of one stream from dir, sorted by
// first sequence. Files that belong to another lease or stream are skipped.
// maxSealedFileBytes bounds one sealed file before it is read: the envelope and signature
// limits plus the fixed layout's header.
const maxSealedFileBytes = observationbatch.MaxEnvelopeBytes + observationbatch.MaxSignatureBytes + 1024

// readHeads reads the stream's signed heads from dir and verifies each under the head domain
// with the provider's key. A head that fails is counted, never used, and the reader says so.
func readHeads(dir string, leaseID uint64, stream observationbatch.Stream, signer []byte) ([]observationbatch.Head, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, fmt.Errorf("read the batches directory: %w", err)
	}
	var heads []observationbatch.Head
	refused := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), observationbatch.HeadSuffix) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, 0, fmt.Errorf("stat %s: %w", entry.Name(), err)
		}
		if info.Size() > maxSealedFileBytes {
			return nil, 0, fmt.Errorf("%s: %d bytes is over the sealed-file limit", entry.Name(), info.Size())
		}
		blob, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, 0, fmt.Errorf("read %s: %w", entry.Name(), err)
		}
		head, err := observationbatch.DecodeHead(blob)
		if err != nil || observationbatch.VerifyHead(signer, head) != nil {
			refused++
			continue
		}
		if head.LeaseID == leaseID && head.Stream == stream {
			heads = append(heads, head)
		}
	}
	return heads, refused, nil
}

// reportHeads says what the newest verified head shows (SG4). It never says the stream is
// complete: a head shows the Agent was alive and what it had recorded, and nothing more.
func reportHeads(report io.Writer, heads []observationbatch.Head, refused int, found logReport, finalized uint64) {
	if refused > 0 {
		fmt.Fprintf(report, "%d signed head(s) did not verify and are not used\n", refused)
	}
	if len(heads) == 0 {
		fmt.Fprintln(report, "no signed head is readable: a silent provider cannot be told from a stopped one, so nothing is shown as current")
		return
	}
	newest := heads[0]
	for _, h := range heads[1:] {
		if h.Height > newest.Height {
			newest = h
		}
	}
	if newest.Height > finalized {
		fmt.Fprintf(report, "the newest head is at finalized height %d, ahead of the reader's %d: its age is unknown\n", newest.Height, finalized)
	} else if age := finalized - newest.Height; age > observationbatch.HeadMaxAgeBlocks {
		fmt.Fprintf(report, "the newest head is %d finalized blocks old (limit %d): the Agent may have stopped or the head is withheld\n", age, observationbatch.HeadMaxAgeBlocks)
	} else {
		fmt.Fprintf(report, "the newest head is %d finalized blocks old\n", age)
	}
	if newest.Covered == nil {
		fmt.Fprintln(report, "the newest head covers no batch yet")
		return
	}
	if len(found.Spans) == 0 {
		fmt.Fprintf(report, "a signed head covers sequence %d, but no batch verified: records are missing from the reader's view\n", newest.Covered.LastSequence)
		return
	}
	last := found.Spans[len(found.Spans)-1]
	switch {
	case newest.Covered.LastSequence > found.Last:
		fmt.Fprintf(report, "a signed head covers sequence %d, the reader verified only through %d: the tail is not verified\n", newest.Covered.LastSequence, found.Last)
	case newest.Covered.LastSequence == found.Last && newest.Covered.Link != last.Link:
		fmt.Fprintf(report, "a signed head covers sequence %d with a different link than the verified batch: the batches and the head disagree\n", found.Last)
	case newest.Covered.LastSequence == found.Last:
		fmt.Fprintf(report, "the newest head covers the newest verified batch (sequence %d)\n", found.Last)
	default:
		fmt.Fprintf(report, "the newest head covers sequence %d, older than the newest verified batch (%d)\n", newest.Covered.LastSequence, found.Last)
	}
}

// ForkConsent names one fork the operator accepts (SG6): the sequence two batches start at and
// the two segments they start in. It never covers a whole lease: a new fork needs a new consent.
type ForkConsent struct {
	Sequence uint64
	First    [16]byte
	Second   [16]byte
}

// parseForkConsent reads "<sequence>:<segment hex>:<segment hex>" (the order of the two
// segments does not matter; both must be 16 bytes of hex and differ).
func parseForkConsent(text string) (ForkConsent, error) {
	parts := strings.Split(text, ":")
	if len(parts) != 3 {
		return ForkConsent{}, errors.New("--accept-fork wants <sequence>:<segment>:<segment>")
	}
	var c ForkConsent
	if _, err := fmt.Sscanf(parts[0], "%d", &c.Sequence); err != nil {
		return ForkConsent{}, fmt.Errorf("--accept-fork sequence: %w", err)
	}
	first, err := hex.DecodeString(parts[1])
	if err != nil || len(first) != 16 {
		return ForkConsent{}, errors.New("--accept-fork: the first segment must be 16 bytes of hex")
	}
	second, err := hex.DecodeString(parts[2])
	if err != nil || len(second) != 16 {
		return ForkConsent{}, errors.New("--accept-fork: the second segment must be 16 bytes of hex")
	}
	copy(c.First[:], first)
	copy(c.Second[:], second)
	if c.First == c.Second {
		return ForkConsent{}, errors.New("--accept-fork: the two segments must differ")
	}
	return c, nil
}

func (c ForkConsent) matches(sequence uint64, a, b [16]byte) bool {
	return c.Sequence == sequence && ((c.First == a && c.Second == b) || (c.First == b && c.Second == a))
}

// reportForks shows both branches of each accepted fork: the segment, and the sequences and
// link of the batch that starts there, so neither branch is taken for the other.
func reportForks(report io.Writer, forks []fork) {
	for _, f := range forks {
		for _, b := range []observationbatch.Sealed{f.A, f.B} {
			fmt.Fprintf(report, "fork at sequence %d, branch in segment %x: sequences %d through %d, link %x\n",
				f.Sequence, b.Header.Segment.ID, b.Header.FirstSequence, b.Header.LastSequence, observationbatch.Link(b))
		}
	}
}

// fork is a sequence two different batches start at, with their two segments.
type fork struct {
	Sequence uint64
	A, B     observationbatch.Sealed
}

// findForks lists the forks in a listing sorted by first sequence (SG13). A fork not named by a
// consent is refused by name, before anything is printed; a named one is returned for the
// report. Identical batches (the same link) are not a fork.
func findForks(sorted []observationbatch.Sealed, consents []ForkConsent) ([]fork, error) {
	var forks []fork
	for i := 1; i < len(sorted); i++ {
		a, b := sorted[i-1], sorted[i]
		if a.Header.FirstSequence != b.Header.FirstSequence || observationbatch.Link(a) == observationbatch.Link(b) {
			continue
		}
		sa, sb := a.Header.Segment.ID, b.Header.Segment.ID
		accepted := false
		for _, c := range consents {
			if c.matches(a.Header.FirstSequence, sa, sb) {
				accepted = true
			}
		}
		if !accepted {
			return nil, fmt.Errorf("fork at sequence %d: two batches start there, in segments %x and %x; nothing is printed (accept it by name with --accept-fork %d:%x:%x)",
				a.Header.FirstSequence, sa, sb, a.Header.FirstSequence, sa, sb)
		}
		forks = append(forks, fork{Sequence: a.Header.FirstSequence, A: a, B: b})
	}
	return forks, nil
}

func readSealedBatches(dir string, leaseID uint64, stream observationbatch.Stream) ([]observationbatch.Sealed, error) {
	batches, _, err := readSealedBatchesConsent(dir, leaseID, stream, nil)
	return batches, err
}

// readSealedBatchesConsent is readSealedBatches with the forks the operator accepts by name.
// It returns the batches and the named forks; a fork the consents do not name is an error.
func readSealedBatchesConsent(dir string, leaseID uint64, stream observationbatch.Stream, consents []ForkConsent) ([]observationbatch.Sealed, []fork, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read the batches directory: %w", err)
	}
	var out []observationbatch.Sealed
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sealed") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, nil, fmt.Errorf("stat %s: %w", entry.Name(), err)
		}
		if info.Size() > maxSealedFileBytes {
			return nil, nil, fmt.Errorf("%s: %d bytes is over the sealed-file limit", entry.Name(), info.Size())
		}
		blob, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, nil, fmt.Errorf("read %s: %w", entry.Name(), err)
		}
		sealed, err := observationbatch.UnmarshalSealed(blob)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if sealed.Header.LeaseID == leaseID && sealed.Header.Stream == stream {
			out = append(out, sealed)
		}
	}
	// Batches are ordered by their first sequence only, which is not a chain order when two
	// segments both start at one sequence: findForks refuses an unnamed fork before anything is printed.
	sort.Slice(out, func(i, j int) bool { return out[i].Header.FirstSequence < out[j].Header.FirstSequence })
	forks, err := findForks(out, consents)
	if err != nil {
		return nil, nil, err
	}
	return out, forks, nil
}

func logStream(name string) (observationbatch.Stream, error) {
	switch name {
	case "stdout":
		return observationbatch.StreamStdout, nil
	case "stderr":
		return observationbatch.StreamStderr, nil
	default:
		return 0, fmt.Errorf("--stream must be stdout or stderr, got %q", name)
	}
}

// observationObjectPrefix is where a lease's sealed batches of one stream live in
// the tenant's object store: one object per batch, named by lease, stream and first
// sequence, so a listing is in sequence order.
func observationObjectPrefix(leaseID uint64, stream string) string {
	return fmt.Sprintf("observation/%d/%s/", leaseID, stream)
}

// fetchObservationObjects downloads a lease's sealed batches from the tenant's
// object store into a new temporary directory, which the caller removes. It uses
// the same storage client as `tenantctl object`, through the chain endpoint.
func fetchObservationObjects(ctx context.Context, endpoint, index, rootPath, keyPath string, leaseID uint64, stream string, trustRPC bool) (string, error) {
	seed, err := loadWalletSeed(keyPath)
	if err != nil {
		return "", err
	}
	key := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)
	root, err := tenantsecrets.LoadRoot(rootPath)
	if err != nil {
		return "", err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoint, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return "", err
	}
	store, err := tenantobjects.Open(tenantobjects.Config{
		IndexPath: index,
		Root:      root,
		Key:       key,
		Keys:      tenantobjects.Registry{RPC: rpc},
	})
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "tenantctl-logs-")
	if err != nil {
		return "", err
	}
	if _, err := store.GetPrefix(ctx, observationObjectPrefix(leaseID, stream), dir); err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("fetch the lease's batches: %w", err)
	}
	return dir, nil
}
