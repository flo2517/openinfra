package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
	if hasLeaseFlag(args) {
		return runLogsLease(args)
	}
	flags := flag.NewFlagSet("tenantctl logs", flag.ContinueOnError)
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint, or a comma-separated list tried in order")
	trustRPC := flags.Bool("trust-rpc", false, "accept an RPC endpoint that is not HTTPS (see checkChainTrust)")
	leaseID := flags.Uint64("lease-id", 0, "the lease whose logs to read")
	batchesDir := flags.String("batches", "", "directory of sealed batch files (*.sealed) from the sink")
	statementPath := flags.String("statement", "", "the provider's key statement file")
	pinPath := flags.String("pin", "", "the file that pins each provider's composite key per chain, on first use")
	keystorePath := flags.String("observation-keystore", "", "the tenant's observation keystore (tenantctl keystore observation)")
	streamName := flags.String("stream", "stdout", "stdout, stderr or metrics")
	acceptChangedKey := flags.Bool("accept-changed-key", false, "accept a provider key that differs from the one pinned for its counter (only if you expect it)")
	oldStatements := flags.String("old-statement", "", "key statements the provider signed under earlier key counters, comma-separated (kept at submit); each is checked against the key pinned for its counter on this machine")
	fromStorage := flags.Bool("from-storage", false, "read the batches from the tenant's decentralized object store instead of --batches")
	index := flags.String("index", "", "the tenant's object index (with --from-storage)")
	root := flags.String("root", "", "the tenant's secrets root file (with --from-storage)")
	key := flags.String("key", "", "the wallet seed file, for the storage client key (with --from-storage)")
	acceptLaterStart := flags.Bool("accept-later-start", false, "accept that the stream now starts later, e.g. after retention removed its old batches (shorter or re-sealed streams still alert). For a single read by a person, not for scripts: it moves the remembered start")
	oldHeads := flags.Bool("old-heads", false, "list the head objects the tenant could remove: all but the newest three verified per segment, never the head the saved progress relies on. Read-only: nothing is deleted (deletion waits for the storage listing)")
	deleteOldHeads := flags.Bool("delete-old-heads", false, "delete the old heads --old-heads lists, from the storage nodes in --nodes; needs --yes")
	yes := flags.Bool("yes", false, "confirm the deletion (with --delete-old-heads)")
	nodesFlag := flags.String("nodes", "", "the storage nodes, <account>@<host>:<port>,... (with --delete-old-heads)")
	acceptFork := flags.String("accept-fork", "", "accept named forks, comma-separated, each <sequence>:<segment>:<segment>. A named fork is reported with both branches; its records are not printed yet")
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
	_, found, err = client.ProviderEd25519(ctx, lease.Provider)
	if err != nil {
		return fmt.Errorf("read the provider's key: %w", err)
	}
	if !found {
		return fmt.Errorf("provider of lease %d is not registered on this chain", *leaseID)
	}
	signers, counter, err := readBatchSigners(ctx, client, lease.Provider, genesis, *statementPath, *pinPath, *oldStatements, *acceptChangedKey)
	if err != nil {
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
	batches, forks, err := readSealedBatchesConsent(dir, *leaseID, stream, signers, consents)
	if err != nil {
		return err
	}
	if len(forks) > 0 {
		reportForks(os.Stderr, forks)
		return errors.New("the stream forks, and the records of a forked stream are not printed yet: nothing is shown as complete")
	}
	report, err := reportSignedLogs(os.Stdout, os.Stderr, observationKey, genesis, batches, counter, time.Now(), *raw)
	if err != nil {
		return err
	}
	if stream == observationbatch.StreamMetrics && len(batches) == 0 {
		metricsReport(os.Stderr, false, time.Time{}, time.Time{})
	}
	// A head under an earlier counter is counted as retired, not refused.
	heads, refusedHeads, retiredHeads, err := readHeadsKeyed(dir, *leaseID, stream, signers[0].composite, genesis, signers[1:])
	if err != nil {
		return err
	}
	rpc := queueregistry.NewHTTPRPC(endpoints[0])
	finalized, err := queueregistry.NewChainReader(rpc, "").FinalizedHeight()
	if err != nil {
		return fmt.Errorf("read the finalized height: %w", err)
	}
	heads, unchecked, offChain, err := headsOnChain(rpc, heads, finalized)
	if err != nil {
		return err
	}
	if unchecked > 0 {
		fmt.Fprintf(os.Stderr, "%d head(s) are newer than the reader's finalized height and cannot be checked yet; the age shown is from the newest checked head\n", unchecked)
	}
	if retiredHeads > 0 {
		fmt.Fprintf(os.Stderr, "%d signed head(s) under a key that is no longer in force are not used: no later key confirms the batches they cover\n", retiredHeads)
	}
	if len(heads) > 0 || retiredHeads == 0 {
		reportHeads(os.Stderr, heads, refusedHeads+offChain, report, finalized)
	}
	report.HeadHeight = newestHeight(heads)
	var deleteNames []string
	if *oldHeads || *deleteOldHeads {
		file, err := readProgress(progressPath(*pinPath))
		if err != nil {
			return fmt.Errorf("--old-heads: the progress file cannot be read, so nothing is listed: %w", err)
		}
		var mustKeep uint64
		if point := findPoint(file, hex.EncodeToString(genesis[:]), *leaseID, *streamName); point != nil {
			mustKeep = point.HeadHeight
		}
		names, err := oldHeadNames(dir, *leaseID, stream, signers[0].composite, genesis, rpc, finalized, headsKept, mustKeep)
		if err != nil {
			return err
		}
		deleteNames = names
		for _, name := range names {
			fmt.Fprintf(os.Stdout, "old head (not deleted): %s\n", name)
		}
		fmt.Fprintf(os.Stderr, "%d old head(s) listed; add --delete-old-heads --yes with --nodes and --key to delete them\n", len(names))
	}
	// The batch reader checks the batches only. The heads of the progress file belong to logs --lease, which sees
	// every node's head and the retired keys; this reader's own head view would lower or rewrite them.
	if err := leaveSavedHeads(&report, progressPath(*pinPath), genesis, *leaseID, *streamName); err != nil {
		return err
	}
	if err := applyProgress(progressPath(*pinPath), genesis, *leaseID, *streamName, report, *acceptLaterStart, os.Stderr); err != nil {
		return err
	}
	// the deletion runs only after the progress check passed and was saved, so the alert of
	// a changed stream is printed before the evidence is removed.
	if *deleteOldHeads {
		if err := deleteListedHeads(dir, *leaseID, stream, signers[0].composite, genesis, deleteNames, *key, *nodesFlag, *chainRPC, *trustRPC, *yes, os.Stdout, os.Stderr); err != nil {
			return err
		}
	}
	if *strict {
		return report.strictError()
	}
	return nil
}

// logReport is what the reader knows about a stream after reading it.
type logReport struct {
	// SilentNodes are the nodes that did not serve their heads in this read: unanswered, or listed
	// a head and did not give it.
	SilentNodes []string
	// NodeHeight is the highest head of this stream each node served and the chain confirms in this read.
	NodeHeight map[string]uint64
	// HeadExplained is set by the progress check when the head regression is explained by silent holders.
	HeadExplained bool
	// HeadKept is set when a holder still serves the saved head under a retired key.
	HeadKept bool
	// NodeRetired is every head each node served under a retired key, confirmed by the chain. The saved head
	// may be any of them: keeping only the highest one lost the saved head once a newer one was written.
	NodeRetired map[string][]retiredHead
	// HeadBlockHex is the block hash of the newest checked head, hex.
	HeadBlockHex string
	// Gaps are the ranges every verified batch declared as not recorded, in order.
	Gaps []observationbatch.Gap
	// Spans are the verified batches, with their links, for the progress check.
	Spans []linkSpan
	// Started, From and Last are the verified range: the first and last verified sequence.
	Started bool
	// HeadHeight is the highest checked head height of this read (0 when none; ).
	HeadHeight uint64
	From       uint64
	Last       uint64
	// Unconfirmed is set when the newest verified batches were signed under a key no longer in force; the tail
	// from UnconfirmedFrom is then vouched for by a retired key alone.
	Unconfirmed     bool
	UnconfirmedFrom uint64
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
	if r.Unconfirmed {
		return exitCodeError{code: 6, msg: fmt.Sprintf("the batches from sequence %d are signed under a key no longer in force, and no later key confirms them", r.UnconfirmedFrom)}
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
// keyedSigner is a provider key that signs batches, with the key counter it was in force under.
type keyedSigner struct {
	composite []byte
	counter   uint64
}

// signedBatch is a sealed batch with the key that verified its signature.
type signedBatch struct {
	sealed observationbatch.Sealed
	signer keyedSigner
}

// reportVerifiedLogs is reportSignedLogs for batches that one key signed.
func reportVerifiedLogs(out, report io.Writer, key *hybridkem.PrivateKey, genesis [32]byte, signer []byte, batches []observationbatch.Sealed, now time.Time, raw bool) (logReport, error) {
	signed := make([]signedBatch, len(batches))
	for i, sealed := range batches {
		signed[i] = signedBatch{sealed: sealed, signer: keyedSigner{composite: signer}}
	}
	var newest uint64
	for _, b := range signed {
		if b.signer.counter > newest {
			newest = b.signer.counter
		}
	}
	return reportSignedLogs(out, report, key, genesis, signed, newest, now, raw)
}

// reportSignedLogs verifies and prints the batches, each under the key that signed it. A batch under an
// older key counter may not come after one under a newer counter: an older key signs nothing after a rotation.
// When the batches span more than one counter, the report says which counter each run of batches was signed under.
func reportSignedLogs(out, report io.Writer, key *hybridkem.PrivateKey, genesis [32]byte, batches []signedBatch, inForce uint64, now time.Time, raw bool) (logReport, error) {
	var chain observationbatch.Chain
	var breakErr error
	var found logReport
	var timeline []timedRecord
	var unknownGaps []observationbatch.Gap
	multi := spansCounters(batches)
	var lastCounter, runFrom uint64
	var counters metricCounters
	for i, batch := range batches {
		sealed, signer := batch.sealed, batch.signer.composite
		if i > 0 && batch.signer.counter < lastCounter {
			breakErr = fmt.Errorf("batch starting at sequence %d is signed under key counter %d, after a batch under counter %d: an older key signs nothing after a rotation", sealed.Header.FirstSequence, batch.signer.counter, lastCounter)
			break
		}
		// A batch under a key that is no longer in force is always named with its counter.
		if (multi || batch.signer.counter < inForce) && (i == 0 || batch.signer.counter != lastCounter) {
			fmt.Fprintf(report, "batches from sequence %d are signed under key counter %d\n", sealed.Header.FirstSequence, batch.signer.counter)
		}
		if i == 0 || batch.signer.counter != lastCounter {
			runFrom = sealed.Header.FirstSequence
		}
		lastCounter = batch.signer.counter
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
		// A metrics batch is decoded whole before any of its records is printed: a malformed sample stops the read.
		var metricText []string
		if sealed.Header.Stream == observationbatch.StreamMetrics {
			lines, err := metricLines(opened.Records, &counters)
			if err != nil {
				breakErr = fmt.Errorf("batch starting at sequence %d: %w", sealed.Header.FirstSequence, err)
				break
			}
			metricText = lines
		}
		chain = trial
		found.Spans = append(found.Spans, linkSpan{First: opened.Header.FirstSequence, Last: opened.Header.LastSequence, Link: observationbatch.Link(sealed)})
		for i, record := range opened.Records {
			timeline = append(timeline, timedRecord{Sequence: record.Sequence, AtMs: record.ReceivedAtMs})
			text := payloadText(record.Payload, raw)
			if metricText != nil {
				text = metricText[i]
			}
			fmt.Fprintf(out, "%d\t%s\n", record.Sequence, text)
		}
		for _, gap := range opened.Gaps {
			found.Gaps = append(found.Gaps, gap)
			if gap.Unknown() {
				// Shown once every batch is read, so the times on both sides are known.
				unknownGaps = append(unknownGaps, gap)
				continue
			}
			fmt.Fprintf(report, "declared gap: sequences %d through %d were not recorded (%d records, %d bytes dropped)\n",
				gap.FirstSequence, gap.LastSequence, gap.DroppedRecords, gap.DroppedBytes)
		}
	}
	for _, gap := range unknownGaps {
		fmt.Fprintf(report, "declared gap: sequences %d through %d: %s\n",
			gap.FirstSequence, gap.LastSequence, unknownGapWording(timeline, gap))
	}
	// The newest batches are signed under a key that is no longer in force, and no later key confirms them: a
	// retired key can extend the tail, so the tail is not shown as confirmed.
	if breakErr == nil && len(batches) > 0 && lastCounter < inForce {
		found.Unconfirmed = true
		found.UnconfirmedFrom = runFrom
		fmt.Fprintf(report, "batches from sequence %d are signed under key counter %d, which is no longer in force; no later key confirms them\n", runFrom, lastCounter)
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
	if len(batches) > 0 && batches[0].sealed.Header.Stream == observationbatch.StreamMetrics {
		metricsReport(report, hasRecords, now, time.UnixMilli(int64(receivedAtMs)))
	}
	if breakErr == nil {
		// The format has no closing record yet: the stream ends without one, and
		// the reader does not show it as complete.
		fmt.Fprintln(report, "no closing record: the stream ends without one, so it is not shown as complete")
	}
	return found, breakErr
}

// spansCounters reports whether the batches were signed under more than one key counter.
func spansCounters(batches []signedBatch) bool {
	for _, b := range batches {
		if b.signer.counter != batches[0].signer.counter {
			return true
		}
	}
	return false
}

// olderSigner loads a key statement the provider signed under an earlier key counter, kept at submit, and returns
// the key pinned for that counter. The chain keeps only the key in force, and the post-quantum half of an older
// key is not on chain, so the pin on this machine is the record the statement is checked against. A counter that
// was never pinned here while it was in force cannot be checked here.
func olderSigner(path string, genesis [32]byte, account [32]byte, pinPath string, current uint64) (keyedSigner, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return keyedSigner{}, fmt.Errorf("read the older key statement: %w", err)
	}
	statement, err := providerkey.DecodeV2(blob)
	if err != nil {
		return keyedSigner{}, fmt.Errorf("%s: %w", path, err)
	}
	counter := statement.Rotations
	if counter >= current {
		return keyedSigner{}, fmt.Errorf("%s is from key counter %d, not earlier than the key in force (counter %d); give the current statement with --statement", path, counter, current)
	}
	pinned, found, err := providerkey.PinnedKey(pinPath, genesis, account[:], counter)
	if err != nil {
		return keyedSigner{}, err
	}
	if !found || len(pinned) < 32 {
		return keyedSigner{}, fmt.Errorf("key counter %d was not pinned on this machine while it was in force, so the logs written under it cannot be read here", counter)
	}
	var ed [32]byte
	copy(ed[:], pinned[:32])
	composite, err := providerkey.VerifyV2(statement, providerkey.ChainKey{Present: ed, Rotations: counter}, genesis, account)
	if err != nil {
		return keyedSigner{}, fmt.Errorf("%s: %w", path, err)
	}
	if !bytes.Equal(composite, pinned) {
		return keyedSigner{}, fmt.Errorf("%s does not match the key pinned for its counter %d", path, counter)
	}
	return keyedSigner{composite: composite, counter: counter}, nil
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
// maxHeadFileBytes bounds one head file: the fixed layout plus a composite signature.
const maxHeadFileBytes = 64 * 1024

const maxSealedFileBytes = observationbatch.MaxEnvelopeBytes + observationbatch.MaxSignatureBytes + 1024

// headsKept is how many heads per segment the reader fetches and verifies: the newest few. Older
// heads stay in the store; the reader does not download or verify all of them.
const headsKept = 3

var headHeightInName = regexp.MustCompile(`head-(\d{20})-`)

// readHeads reads the stream's newest signed heads from dir, per segment, and verifies each under
// the head domain with the provider's key and against the chain's genesis. A head that
// fails is counted, never used, and the reader says so.
func readHeads(dir string, leaseID uint64, stream observationbatch.Stream, signer []byte, genesis [32]byte) ([]observationbatch.Head, int, error) {
	heads, refused, _, err := readHeadsKeyed(dir, leaseID, stream, signer, genesis, nil)
	return heads, refused, err
}

// readHeadsKeyed is readHeads with the keys of earlier counters. A head that does not verify under the key in
// force but verifies under one of them is counted as retired and not used: nothing here says where that key was
// retired, so the head proves nothing about the tail, and it is not a head that was changed.
func readHeadsKeyed(dir string, leaseID uint64, stream observationbatch.Stream, signer []byte, genesis [32]byte, retired []keyedSigner) ([]observationbatch.Head, int, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("read the batches directory: %w", err)
	}
	label, err := streamLabel(stream)
	if err != nil {
		return nil, 0, 0, err
	}
	type candidate struct {
		name   string
		height uint64
	}
	bySegment := map[string][]candidate{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), observationbatch.HeadSuffix) {
			continue
		}
		name := entry.Name()
		// the folder holds both streams; a head of the other stream is not this stream's.
		if !strings.HasPrefix(name, streamFlatPrefix(leaseID, label)) {
			continue
		}
		var height uint64
		group := name
		if m := headHeightInName.FindStringSubmatchIndex(name); m != nil {
			fmt.Sscanf(name[m[2]:m[3]], "%d", &height)
			group = name[:m[0]]
		}
		bySegment[group] = append(bySegment[group], candidate{name: name, height: height})
	}
	var heads []observationbatch.Head
	refused, retiredCount := 0, 0
	for _, list := range bySegment {
		heightsDone := map[uint64]bool{}
		// The height in a name is a hint: nobody signed it. Go down the list, newest name
		// first, until headsKept heads verify, with a bound on the tries.
		sort.Slice(list, func(i, j int) bool { return list[i].height > list[j].height })
		kept := 0
		// No bound on the tries: the download is bounded per node by selectHeadCopies, and a name
		// that does not verify does not use up the heads after it. Only the heads kept are capped.
		for _, c := range list {
			if kept == headsKept {
				break
			}
			head, ok, err := readVerifiedHead(dir, c.name, signer, genesis, leaseID, stream)
			if err != nil {
				return nil, 0, 0, err
			}
			if !ok {
				under, err := headUnderRetiredKey(dir, c.name, retired, genesis, leaseID, stream)
				if err != nil {
					return nil, 0, 0, err
				}
				if under {
					retiredCount++
					continue
				}
			}
			if !ok || !headNameMatches(c.name, head, stream) {
				refused++
				continue
			}
			if heightsDone[head.Height] {
				continue // one head per height
			}
			heightsDone[head.Height] = true
			heads = append(heads, head)
			kept++
		}
	}
	return heads, refused, retiredCount, nil
}

// headUnderRetiredKey reports whether a head verifies under one of the keys of earlier counters.
func headUnderRetiredKey(dir, name string, retired []keyedSigner, genesis [32]byte, leaseID uint64, stream observationbatch.Stream) (bool, error) {
	for _, r := range retired {
		_, ok, err := readVerifiedHead(dir, name, r.composite, genesis, leaseID, stream)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// readVerifiedHead reads one head file and reports whether it verifies for this stream and chain.
func readVerifiedHead(dir, name string, signer []byte, genesis [32]byte, leaseID uint64, stream observationbatch.Stream) (observationbatch.Head, bool, error) {
	info, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		return observationbatch.Head{}, false, fmt.Errorf("stat %s: %w", name, err)
	}
	if info.Size() > maxHeadFileBytes {
		return observationbatch.Head{}, false, nil
	}
	blob, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return observationbatch.Head{}, false, fmt.Errorf("read %s: %w", name, err)
	}
	head, err := observationbatch.DecodeHead(blob)
	if err != nil || observationbatch.VerifyHead(signer, head) != nil || head.Genesis != genesis {
		return observationbatch.Head{}, false, nil
	}
	if head.LeaseID != leaseID || head.Stream != stream {
		return observationbatch.Head{}, false, nil
	}
	return head, true, nil
}

// headAheadSlack is how many finalized blocks above the reader's own finalized height a head may
// be and still be read: the reader's view can lag by a few blocks. Further ahead it is refused
// a head that cannot be checked must not become the newest one.
const headAheadSlack = 3

// newestHeight is the highest height among the checked heads, 0 when there are none.
func newestHeight(heads []observationbatch.Head) uint64 {
	var highest uint64
	for _, h := range heads {
		if h.Height > highest {
			highest = h.Height
		}
	}
	return highest
}

// oldHeadNames lists the head objects of a stream that could be removed. Only a head
// that verifies, whose name matches its signed height and cover, and whose block hash is the
// finalized block at its height can count. Per segment, all but the newest `keep` checked heads are
// listed, never the head at mustKeepHeight (the progress head). A head that is unchecked, far ahead,
// or whose name does not match is never listed. A segment whose checked heads disagree is refused,
// and an unreadable progress file stops the listing. Nothing is deleted here.
func oldHeadNames(dir string, leaseID uint64, stream observationbatch.Stream, signer []byte, genesis [32]byte, rpc queueregistry.RPC, finalized uint64, keep int, mustKeepHeight uint64) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read the batches directory: %w", err)
	}
	type candidate struct {
		name string
		head observationbatch.Head
	}
	bySegment := map[[16]byte][]candidate{}
	hashAt := map[uint64][32]byte{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), observationbatch.HeadSuffix) {
			continue
		}
		head, ok, err := readVerifiedHead(dir, entry.Name(), signer, genesis, leaseID, stream)
		if err != nil {
			return nil, err
		}
		if !ok || !headNameMatches(entry.Name(), head, stream) || head.Height > finalized+headAheadSlack {
			continue
		}
		if head.Height > finalized {
			continue // within the slack: not checkable yet, so never listed
		}
		// One chain call per height, not per file, and each head is compared with that
		// height's hash, never with another head's verdict.
		want, seen := hashAt[head.Height]
		if !seen {
			want, err = chainBlockHash(rpc, head.Height)
			if err != nil {
				return nil, err
			}
			hashAt[head.Height] = want
		}
		if head.BlockHash != want {
			continue
		}
		bySegment[head.Segment] = append(bySegment[head.Segment], candidate{name: entry.Name(), head: head})
	}
	var names []string
	for segment, list := range bySegment {
		// Two checked heads that disagree at one sequence: grouped by sequence, so the check is
		// linear in the number of heads, not every pair.
		links := map[uint64][32]byte{}
		for _, c := range list {
			if c.head.Covered == nil {
				continue
			}
			seq := c.head.Covered.LastSequence
			if link, ok := links[seq]; ok && link != c.head.Covered.Link {
				return nil, fmt.Errorf("segment %x has two checked heads that disagree at sequence %d: nothing is listed for removal", segment, seq)
			}
			links[seq] = c.head.Covered.Link
		}
		// Count one height once: the newest `keep` distinct heights are kept, with every
		// name at those heights; a second name at a height is never a second "newest" head.
		var heights []uint64
		seen := map[uint64]bool{}
		for _, c := range list {
			if !seen[c.head.Height] {
				seen[c.head.Height] = true
				heights = append(heights, c.head.Height)
			}
		}
		sort.Slice(heights, func(i, j int) bool { return heights[i] > heights[j] })
		kept := map[uint64]bool{}
		for i, h := range heights {
			if i < keep {
				kept[h] = true
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].name < list[j].name })
		for _, c := range list {
			if kept[c.head.Height] || c.head.Height == mustKeepHeight {
				continue
			}
			names = append(names, c.name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// headNameMatches reports whether a head file's name carries the head's own signed height and
// cover: a copy of a head under another name is not counted.
//
// The whole name is compared, segment included: the name the writer makes for the head,
// with "/" written as "_" as the local copy has it. A copy under another segment's prefix is not
// the head's own name.
func headNameMatches(name string, h observationbatch.Head, stream observationbatch.Stream) bool {
	label, err := streamLabel(stream)
	if err != nil {
		return false
	}
	cover := "none"
	if h.Covered != nil {
		cover = fmt.Sprintf("%020d", h.Covered.LastSequence)
	}
	want := fmt.Sprintf("observation_%d_%s_%x_head-%020d-%s%s", h.LeaseID, label, h.Segment, h.Height, cover, observationbatch.HeadSuffix)
	return name == want
}

// streamLabel is the stream's name in an object name.
func streamLabel(stream observationbatch.Stream) (string, error) {
	switch stream {
	case observationbatch.StreamStdout:
		return "stdout", nil
	case observationbatch.StreamStderr:
		return "stderr", nil
	case observationbatch.StreamMetrics:
		return "metrics", nil
	default:
		return "", fmt.Errorf("no name for stream %d", stream)
	}
}

// chainBlockHash is the hash of the finalized block at a height.
func chainBlockHash(rpc queueregistry.RPC, height uint64) ([32]byte, error) {
	var out [32]byte
	raw, err := rpc.Call("chain_getBlockHash", height)
	if err != nil {
		return out, fmt.Errorf("read the finalized block at height %d: %w", height, err)
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return out, fmt.Errorf("chain_getBlockHash: %w", err)
	}
	want, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil || len(want) != 32 {
		return out, fmt.Errorf("chain_getBlockHash at height %d: not a 32-byte hash", height)
	}
	copy(out[:], want)
	return out, nil
}

// headOnChain reports whether a head's block hash is the hash of the finalized block at its height.
func headOnChain(rpc queueregistry.RPC, h observationbatch.Head) (bool, error) {
	want, err := chainBlockHash(rpc, h.Height)
	return err == nil && want == h.BlockHash, err
}

// headsOnChain keeps the heads whose block hash is the hash of the finalized block at their height
// . A head at a height above the reader's finalized height cannot be checked yet and is kept
// with "age unknown" from reportHeads. Returns the kept heads and how many were refused.
func headsOnChain(rpc queueregistry.RPC, heads []observationbatch.Head, finalized uint64) (checked []observationbatch.Head, unchecked, refused int, err error) {
	var kept []observationbatch.Head
	for _, h := range heads {
		if h.Height > finalized+headAheadSlack {
			refused++
			continue
		}
		if h.Height > finalized {
			// Within the slack: its block cannot be checked yet, so it is not the newest checked head.
			unchecked++
			continue
		}
		raw, err := rpc.Call("chain_getBlockHash", h.Height)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("read the finalized block at height %d: %w", h.Height, err)
		}
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, 0, 0, fmt.Errorf("chain_getBlockHash: %w", err)
		}
		want, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
		if err != nil || len(want) != 32 || !bytes.Equal(want, h.BlockHash[:]) {
			refused++
			continue
		}
		kept = append(kept, h)
	}
	return kept, unchecked, refused, nil
}

// reportHeads says what the newest verified head shows. It never says the stream is
// complete: a head shows the Agent was alive and what it had recorded, and nothing more.
func reportHeads(report io.Writer, heads []observationbatch.Head, refused int, found logReport, finalized uint64) {
	lines, _, _ := headFindings(heads, refused, 0, found, finalized)
	for _, line := range lines {
		fmt.Fprintln(report, line)
	}
}

// headFindings says what the heads show, and returns the findings the read must act on: reasons that
// keep the read from being complete, and hard errors where the provider's own signatures contradict
// each other. The off-chain heads are counted apart from the ones that did not verify: their
// signature is good, the chain they disagree with is read through one endpoint.
func headFindings(heads []observationbatch.Head, refused, offChain int, found logReport, finalized uint64) (lines, reasons, hard []string) {
	say := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	reason := func(format string, args ...any) {
		text := fmt.Sprintf(format, args...)
		lines = append(lines, text)
		reasons = append(reasons, text)
	}
	if refused > 0 {
		say("%d signed head(s) did not verify and are not used", refused)
	}
	if offChain > 0 {
		reason("%d signed head(s) are signed but not the block of the chain at their height: refused, and their bytes are kept as evidence", offChain)
	}
	if len(heads) == 0 {
		if found.Started {
			reason("no signed head is readable although batches verified: the head is withheld or missing")
		} else {
			say("no signed head is readable: a stream writes its start head when it starts, so this is a stream that never started, or a head that is withheld; nothing is shown as current")
		}
		return lines, reasons, hard
	}
	// two verified heads of one segment that disagree at one sequence are proof, whatever the newest says.
	for i := range heads {
		for j := i + 1; j < len(heads); j++ {
			a, b := heads[i], heads[j]
			if a.Segment == b.Segment && a.Covered != nil && b.Covered != nil &&
				a.Covered.LastSequence == b.Covered.LastSequence && a.Covered.Link != b.Covered.Link {
				text := fmt.Sprintf("two signed heads of segment %x disagree at sequence %d (heights %d and %d): the provider's record was changed",
					a.Segment, a.Covered.LastSequence, a.Height, b.Height)
				hard = append(hard, text)
				lines = append(lines, text)
			}
		}
	}
	newest := heads[0]
	for _, h := range heads[1:] {
		if h.Height > newest.Height {
			newest = h
		}
	}
	if newest.Height > finalized {
		say("the newest head is at finalized height %d, ahead of the reader's %d: its age is unknown", newest.Height, finalized)
	} else if age := finalized - newest.Height; age > observationbatch.HeadMaxAgeBlocks {
		reason("the newest head is %d finalized blocks old (limit %d): the Agent may have stopped or the head is withheld", age, observationbatch.HeadMaxAgeBlocks)
	} else {
		say("the newest head is %d finalized blocks old", age)
	}
	if newest.Covered == nil {
		say("the stream started at height %d and has recorded no batch: silent, which is not the same as no head", newest.Height)
		return lines, reasons, hard
	}
	if len(found.Spans) == 0 {
		reason("a signed head covers sequence %d, but no batch verified: records are missing from the reader's view", newest.Covered.LastSequence)
		return lines, reasons, hard
	}
	last := found.Spans[len(found.Spans)-1]
	switch {
	case newest.Covered.LastSequence > found.Last:
		reason("a signed head covers sequence %d, the reader verified only through %d: the tail is not verified", newest.Covered.LastSequence, found.Last)
	case newest.Covered.LastSequence == found.Last && newest.Covered.Link != last.Link:
		text := fmt.Sprintf("a signed head covers sequence %d with a different link than the verified batch: the batches and the head disagree", found.Last)
		hard = append(hard, text)
		lines = append(lines, text)
	case newest.Covered.LastSequence == found.Last:
		say("the newest head covers the newest verified batch (sequence %d)", found.Last)
	default:
		say("the newest head covers sequence %d, older than the newest verified batch (%d)", newest.Covered.LastSequence, found.Last)
	}
	return lines, reasons, hard
}

// ForkConsent names one fork the operator accepts: the sequence two batches start at and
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

// findForks lists the forks in a listing sorted by first sequence. A fork not named by a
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

// readSealedBatches lists a lease's batches without checking their signatures. It is for tests
// that build the listing themselves; the reader uses readSealedBatchesConsent.
func readSealedBatches(dir string, leaseID uint64, stream observationbatch.Stream) ([]observationbatch.Sealed, error) {
	batches, err := listSealedBatches(dir, leaseID, stream)
	if err != nil {
		return nil, err
	}
	if _, err := findForks(batches, nil); err != nil {
		return nil, err
	}
	return batches, nil
}

// readSealedBatchesConsent lists a lease's batches, verifies each signature with the provider's key
// before anything else, and then looks for forks. An unsigned or forged file is an
// error that names the file, never a fork.
func readSealedBatchesConsent(dir string, leaseID uint64, stream observationbatch.Stream, signers []keyedSigner, consents []ForkConsent) ([]signedBatch, []fork, error) {
	batches, err := listSealedBatches(dir, leaseID, stream)
	if err != nil {
		return nil, nil, err
	}
	// Each batch must verify under one of the keys, and the key that verifies it is kept with it.
	signed := make([]signedBatch, 0, len(batches))
	for _, sealed := range batches {
		var by *keyedSigner
		var firstErr error
		for i := range signers {
			err := observationbatch.VerifySignature(signers[i].composite, sealed)
			if err == nil {
				by = &signers[i]
				break
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		if by == nil {
			return nil, nil, fmt.Errorf("batch starting at sequence %d: %w; the listing is refused before any fork check", sealed.Header.FirstSequence, firstErr)
		}
		signed = append(signed, signedBatch{sealed: sealed, signer: *by})
	}
	forks, err := findForks(batches, consents)
	if err != nil {
		return nil, nil, err
	}
	return signed, forks, nil
}

// listSealedBatches reads the lease's .sealed files from dir, sorted by first sequence. The order is
// not a chain order when two segments both start at one sequence: findForks decides that.
func listSealedBatches(dir string, leaseID uint64, stream observationbatch.Stream) ([]observationbatch.Sealed, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read the batches directory: %w", err)
	}
	var out []observationbatch.Sealed
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sealed") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", entry.Name(), err)
		}
		if info.Size() > maxSealedFileBytes {
			return nil, fmt.Errorf("%s: %d bytes is over the sealed-file limit", entry.Name(), info.Size())
		}
		blob, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", entry.Name(), err)
		}
		sealed, err := observationbatch.UnmarshalSealed(blob)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if sealed.Header.LeaseID == leaseID && sealed.Header.Stream == stream {
			out = append(out, sealed)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Header.FirstSequence < out[j].Header.FirstSequence })
	return out, nil
}

func logStream(name string) (observationbatch.Stream, error) {
	switch name {
	case "stdout":
		return observationbatch.StreamStdout, nil
	case "stderr":
		return observationbatch.StreamStderr, nil
	case "metrics":
		return observationbatch.StreamMetrics, nil
	default:
		return 0, fmt.Errorf("--stream must be stdout, stderr or metrics, got %q", name)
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

// deleteListedHeads deletes the old heads --old-heads listed, on the storage nodes, and nothing
// else. It refuses when any head in the folder cannot be read or verified, when a listed
// name is the newest verified head of its segment, or when --yes is missing. The local name of a
// head is its object name with "_" for "/", and no part of an object name has "_" in it.
func deleteListedHeads(dir string, leaseID uint64, stream observationbatch.Stream, signer []byte, genesis [32]byte, names []string, keyPath, nodesValue, chainValue string, trustRPC, yes bool, stdout, stderr io.Writer) error {
	if len(names) == 0 {
		fmt.Fprintln(stderr, "no old heads to delete")
		return nil
	}
	if keyPath == "" || nodesValue == "" || chainValue == "" {
		return errors.New("--delete-old-heads needs --key, --nodes and --chain")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read the batches directory: %w", err)
	}
	label, err := streamLabel(stream)
	if err != nil {
		return err
	}
	newest := map[[16]byte]uint64{}
	for _, entry := range entries {
		// Heads of the other stream are not this stream's to check.
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), observationbatch.HeadSuffix) || !strings.Contains(entry.Name(), "_"+label+"_") {
			continue
		}
		head, ok, err := readVerifiedHead(dir, entry.Name(), signer, genesis, leaseID, stream)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s cannot be read or verified: nothing is deleted", entry.Name())
		}
		if head.Height >= newest[head.Segment] {
			newest[head.Segment] = head.Height
		}
	}
	listed := map[string]bool{}
	for _, name := range names {
		listed[name] = true
	}
	for _, entry := range entries {
		if !listed[entry.Name()] {
			continue
		}
		head, _, err := readVerifiedHead(dir, entry.Name(), signer, genesis, leaseID, stream)
		if err != nil {
			return err
		}
		if head.Height >= newest[head.Segment] {
			return fmt.Errorf("%s is the newest verified head of its segment: nothing is deleted", entry.Name())
		}
	}
	objects, segments, bySegment := groupBySegment(names)
	if !yes {
		for _, object := range objects {
			fmt.Fprintf(stdout, "would delete: %s\n", object)
		}
		return fmt.Errorf("%d old head(s) would be deleted: pass --yes to delete them", len(objects))
	}
	// The wallet is read only after the genesis it signs for is pinned (the genesis pin rule).
	if err := checkStoredGenesis(keyPath, genesis, false); err != nil {
		return err
	}
	seed, err := loadWalletSeed(keyPath)
	if err != nil {
		return err
	}
	key := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)
	endpoints, err := tenantclient.ParseEndpoints(chainValue)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if len(endpoints) != 1 {
		return errors.New("--chain: delete takes one endpoint")
	}
	if err := checkChainTrust(endpoints, trustRPC, stderr); err != nil {
		return err
	}
	bridge, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	store, err := tenantobjects.Open(tenantobjects.Config{Key: key, Keys: tenantobjects.Registry{RPC: bridge}})
	if err != nil {
		return err
	}
	var nodeList []tenantobjects.NodeAddress
	for _, value := range splitLocators(nodesValue) {
		node, err := tenantobjects.ParseNodeAddress(value)
		if err != nil {
			return err
		}
		nodeList = append(nodeList, node)
	}
	// before anything is deleted, every node must hold the bytes the tenant has under each
	// name: the blob id of the local file is what the node lists for it.
	want := make(map[string]tenantobjects.Hash, len(names))
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("read %s to check it: %w", name, err)
		}
		id, err := tenantobjects.BlobIDOf(data)
		if err != nil {
			return err
		}
		want[strings.ReplaceAll(name, "_", "/")] = id
	}
	for _, node := range nodeList {
		if err := store.CheckNamedIDs(context.Background(), node, want); err != nil {
			return err
		}
	}
	var failures []error
	for _, node := range nodeList {
		// One call per segment: the node lists the common prefix of a call, so a segment's
		// own prefix keeps each listing short. A stop names where it was, so a run can resume.
		del := func(ctx context.Context, names []string) ([]string, error) {
			return store.DeleteNamed(ctx, node, names)
		}
		wait := func(d time.Duration) error {
			time.Sleep(d)
			return nil
		}
		if err := deleteAllSegments(context.Background(), del, segments, bySegment, wait, node.String(), stdout, stderr); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", node, err))
		}
	}
	return errors.Join(failures...)
}

// groupBySegment turns the local names into object names and groups them by segment: one
// DeleteNamed call per segment, in the order the names were listed. The segment of an object is
// its name up to "/head-".
func groupBySegment(names []string) (objects, segments []string, bySegment map[string][]string) {
	bySegment = map[string][]string{}
	for _, name := range names {
		object := strings.ReplaceAll(name, "_", "/")
		objects = append(objects, object)
		segment := object
		if i := strings.Index(object, "/head-"); i >= 0 {
			segment = object[:i]
		}
		if _, seen := bySegment[segment]; !seen {
			segments = append(segments, segment)
		}
		bySegment[segment] = append(bySegment[segment], object)
	}
	return objects, segments, bySegment
}

// deletePace is the wait between two runs when the node stops the deletion (the node serves ten
// pages a minute, shared by every segment of the node).
const deletePace = time.Minute

// maxDeleteRuns bounds the runs of one segment, so a node that never ends the segment stops the command.
const maxDeleteRuns = 100_000

// maxOtherStops bounds the stops that are not the pace (the node is down or refuses): those end the
// segment after this many, with no wait for a minute each.
const maxOtherStops = 3

// maxIdleRuns bounds the runs in a row that delete nothing, so a node that never progresses ends
// the command, after about this many paces.
const maxIdleRuns = 60

// namedDelete is DeleteNamed on one node.
type namedDelete func(ctx context.Context, names []string) ([]string, error)

// deleteAllSegments deletes every segment's names on one node. A segment that fails does not stop
// the others: the pace is shared by the node's segments, so a segment that finds the pace
// used up waits, and the rest still run. The failures are joined.
func deleteAllSegments(ctx context.Context, del namedDelete, segments []string, bySegment map[string][]string, wait func(time.Duration) error, node string, stdout, stderr io.Writer) error {
	var failures []error
	for _, segment := range segments {
		if err := deleteSegmentUntilDone(ctx, del, bySegment[segment], wait, node, stdout, stderr); err != nil {
			failures = append(failures, fmt.Errorf("segment %s: %w", segment, err))
		}
	}
	return errors.Join(failures...)
}

// deleteSegmentUntilDone deletes the names of one segment, and keeps going after the node stops it.
// A stop says every name up to After is handled (storage's StoppedError), so the next run starts
// with the names after it, after the pace. A run that deletes nothing is waited out too, and only
// maxIdleRuns of them in a row end the segment. A name the node does not list is reported and
// finishes the segment. Anything else that fails ends it.
func deleteSegmentUntilDone(ctx context.Context, del namedDelete, names []string, wait func(time.Duration) error, node string, stdout, stderr io.Writer) error {
	remaining := slices.Clone(names)
	sort.Strings(remaining)
	idle, otherStops := 0, 0
	for runs := 1; len(remaining) > 0; runs++ {
		if runs > maxDeleteRuns {
			return fmt.Errorf("%d name(s) still listed after %d runs: stopping", len(remaining), runs)
		}
		deleted, err := del(ctx, remaining)
		for _, name := range deleted {
			fmt.Fprintf(stdout, "%s: deleted %q\n", node, name)
		}
		if errors.Is(err, tenantobjects.ErrNotNamed) {
			fmt.Fprintf(stderr, "%s: %v\n", node, err)
		}
		var stopped *tenantobjects.StoppedError
		if !errors.As(err, &stopped) {
			if err != nil && !errors.Is(err, tenantobjects.ErrNotNamed) {
				return err
			}
			return nil
		}
		if len(deleted) == 0 && stopped.After == "" {
			idle++
			if idle >= maxIdleRuns {
				return fmt.Errorf("no progress in %d runs: %w", idle, stopped)
			}
		} else {
			idle = 0
		}
		var next []string
		for _, name := range remaining {
			if name > stopped.After {
				next = append(next, name)
			}
		}
		// Only the pace is waited out. Any other stop (the node is down, or refuses) ends the segment
		// after maxOtherStops tries.
		pace := status.Code(stopped.Err) == codes.ResourceExhausted
		if !pace {
			otherStops++
			if otherStops >= maxOtherStops {
				return fmt.Errorf("%d name(s) left after %d stops that are not the pace: %w", len(next), otherStops, stopped)
			}
		}
		fmt.Fprintf(stderr, "%s: paused after %q with %d name(s) left; continuing\n", node, stopped.After, len(next))
		remaining = next
		if len(remaining) > 0 && pace {
			if err := wait(deletePace); err != nil {
				return err
			}
		}
	}
	return nil
}

// timedRecord is a verified record's sequence and the time it was received, in Unix milliseconds.
type timedRecord struct {
	Sequence uint64
	AtMs     uint64
}

// unknownGapWording says what is known about a gap of unknown size: it is shown by the times
// of the verified records on either side of it, never by a number of lines.
func unknownGapWording(timeline []timedRecord, gap observationbatch.Gap) string {
	var before, after *timedRecord
	for i := range timeline {
		record := &timeline[i]
		if record.Sequence < gap.FirstSequence {
			before = record
		}
		if record.Sequence > gap.LastSequence && after == nil {
			after = record
		}
	}
	at := func(ms uint64) string {
		return time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339)
	}
	switch {
	case before != nil && after != nil:
		return fmt.Sprintf("an unknown number of lines may be missing between %s and %s", at(before.AtMs), at(after.AtMs))
	case before != nil:
		return fmt.Sprintf("an unknown number of lines may be missing after %s", at(before.AtMs))
	case after != nil:
		return fmt.Sprintf("an unknown number of lines may be missing before %s", at(after.AtMs))
	default:
		return "an unknown number of lines may be missing, with no verified record on either side"
	}
}

// pinChangeError is the pin's refusal in words that say what changed. It matches providerkey.ErrPinChanged with
// errors.Is, and its text is its own, so the sentinel's advice to pass the flag is not repeated where it does not apply.
type pinChangeError struct {
	why string
}

func (e *pinChangeError) Error() string { return e.why }

func (e *pinChangeError) Unwrap() error { return providerkey.ErrPinChanged }

// pinChangedError says why the pinned key for the statement's counter differs from the key in force. A changed
// Ed25519 half is not a rotation (a rotation is a new counter with its own pin); a changed post-quantum
// half under the same Ed25519 key is not a normal change either, and the accept flag is not suggested for it.
func pinChangedError(pinned []byte, inForce providerkey.ChainKey) error {
	if len(pinned) < 32 {
		return providerkey.ErrPinChanged
	}
	if !bytes.Equal(pinned[:32], inForce.Present[:]) {
		// A rotation is a new counter with its own pin, so the pin of this counter never differs from a rotation.
		return &pinChangeError{why: fmt.Sprintf("the key pinned for counter %d differs from the key the chain has in force at that counter; do not accept it without checking with the provider", inForce.Rotations)}
	}
	return &pinChangeError{why: "the post-quantum half of the provider's key changed, but its Ed25519 key did not and the chain shows no rotation; this is not a normal change, so do not accept it without checking with the provider"}
}

// staleStatementError says what a refused key statement means for the tenant. A statement under a counter below the
// one in force predates a rotation, and is named as such (a rotation is named only when the chain is past the
// statement's counter). Its logs are read with --old-statement and the key pinned for its counter.
func staleStatementError(err error, statementCounter uint64, inForce providerkey.ChainKey) error {
	if !errors.Is(err, providerkey.ErrCounter) && !errors.Is(err, providerkey.ErrNotChainKey) {
		return err
	}
	// A rotation is named only when the chain is past the statement's counter.
	if inForce.Rotations > statementCounter {
		return fmt.Errorf("the provider rotated its key after this statement was made (its counter %d, the key in force %d); give the current statement with --statement and this one with --old-statement: %w", statementCounter, inForce.Rotations, err)
	}
	return fmt.Errorf("this statement is not from this provider's key on this chain (its counter %d, the chain's %d): %w", statementCounter, inForce.Rotations, err)
}

// keyInForcer is the chain read the key path needs: the provider's key in force.
type keyInForcer interface {
	KeyInForce(ctx context.Context, account [32]byte) (providerkey.ChainKey, error)
}

// readBatchSigners is the key path the batch readers share: the provider's key statement is verified
// against the key in force on the chain, pinned per counter, and each older statement the tenant names
// is verified under its own pin. It returns the signers each batch is checked with.
func readVerifiedStatement(ctx context.Context, client keyInForcer, provider, genesis [32]byte, statementPath, pinPath, oldStatements string, acceptChangedKey bool) ([]keyedSigner, uint64, verifiedStatement, error) {
	inForce, err := client.KeyInForce(ctx, provider)
	if err != nil {
		return nil, 0, verifiedStatement{}, fmt.Errorf("read the provider's key in force: %w", err)
	}

	statementBlob, err := os.ReadFile(statementPath)
	if err != nil {
		return nil, 0, verifiedStatement{}, fmt.Errorf("read the key statement: %w", err)
	}
	statement, err := providerkey.DecodeV2(statementBlob)
	if err != nil {
		return nil, 0, verifiedStatement{}, err
	}
	composite, err := providerkey.VerifyV2(statement, inForce, genesis, provider)
	if err != nil {
		return nil, 0, verifiedStatement{}, fmt.Errorf("key statement: %w", staleStatementError(err, statement.Rotations, inForce))
	}
	highest, hadPin, err := providerkey.HighestPinnedCounter(pinPath, genesis, provider[:])
	if err != nil {
		return nil, 0, verifiedStatement{}, err
	}
	if err := providerkey.CheckPin(pinPath, genesis, provider[:], statement.Rotations, composite, acceptChangedKey); err != nil {
		if errors.Is(err, providerkey.ErrPinChanged) {
			pinned, _, perr := providerkey.PinnedKey(pinPath, genesis, provider[:], statement.Rotations)
			if perr != nil {
				return nil, 0, verifiedStatement{}, perr
			}
			return nil, 0, verifiedStatement{}, pinChangedError(pinned, inForce)
		}
		return nil, 0, verifiedStatement{}, err
	}
	// A counter pinned after an earlier one is a rotation, and the tenant is told so.
	if hadPin && statement.Rotations > highest {
		fmt.Fprintf(os.Stderr, "the provider rotated its key: counter %d, now pinned\n", statement.Rotations)
	}
	// The batches each key counter signed are checked under that counter's pin.
	signers := []keyedSigner{{composite: composite, counter: statement.Rotations}}
	for _, text := range strings.Split(oldStatements, ",") {
		if strings.TrimSpace(text) == "" {
			continue
		}
		older, err := olderSigner(strings.TrimSpace(text), genesis, provider, pinPath, statement.Rotations)
		if err != nil {
			return nil, 0, verifiedStatement{}, err
		}
		signers = append(signers, older)
	}
	return signers, statement.Rotations, verifiedStatement{Raw: statementBlob, Counter: statement.Rotations, Key: composite}, nil
}

// verifiedStatement is a provider key statement as the check verified it: its bytes as read, its counter, and the
// composite key it verified to. The record keeps these, so a later read compares them and never the file again.
type verifiedStatement struct {
	Raw     []byte
	Counter uint64
	Key     []byte
}

// readBatchSigners is readVerifiedStatement without the verified statement.
func readBatchSigners(ctx context.Context, client keyInForcer, provider, genesis [32]byte, statementPath, pinPath, oldStatements string, acceptChangedKey bool) ([]keyedSigner, uint64, error) {
	signers, counter, _, err := readVerifiedStatement(ctx, client, provider, genesis, statementPath, pinPath, oldStatements, acceptChangedKey)
	return signers, counter, err
}

// retiredHead is a head under a retired key that the chain confirms: its height and block hash.
type retiredHead struct {
	Height uint64
	Hash   [32]byte
}

// newestBlockHex is the block hash of the newest of the heads, hex, or empty when there is none.
func newestBlockHex(heads []observationbatch.Head) string {
	var best *observationbatch.Head
	for i := range heads {
		if best == nil || heads[i].Height > best.Height {
			best = &heads[i]
		}
	}
	if best == nil {
		return ""
	}
	return hex.EncodeToString(best.BlockHash[:])
}

// streamFlatPrefix is the start of the flat name of a stream's files in the reader's folder.
func streamFlatPrefix(leaseID uint64, label string) string {
	return fmt.Sprintf("observation_%d_%s_", leaseID, label)
}
