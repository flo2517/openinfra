package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantlogs"
)

// The signature and chain step of `logs --lease N`. Each name that has one content is written to a
// folder under the name the batch reader expects, and the existing checks run on that folder for each
// stream: the signatures under the provider's key statement (in force, pinned, and older statements),
// the segments, the gaps and the forks. A name with more than one content is a fork: nothing under it
// is shown, and the reader says so.

// leaseKeyInputs are the files the signature step needs, as the batch reader takes them.
type leaseKeyInputs struct {
	chainRPC, statementPath, pinPath, oldStatements, keystorePath string
	trustRPC, acceptChangedKey, raw, strict                       bool
}

// providerAccount decodes the record's provider, which is written as 64 hex digits.
func providerAccount(text string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil || len(raw) != len(out) {
		return out, errors.New("the lease record's provider is not a 32-byte account")
	}
	copy(out[:], raw)
	return out, nil
}

// refuseForks names every name with two contents and returns an error when there is one.
func refuseForks(out io.Writer, contents leaseContents) error {
	var forked []string
	for _, named := range contents.Names {
		if len(named.Versions) > 1 {
			forked = append(forked, named.Name)
		}
	}
	if len(forked) == 0 {
		return nil
	}
	fmt.Fprintf(out, "%d name(s) fork: nothing under them is shown\n", len(forked))
	return errors.New("the logs fork: nothing is shown as complete")
}

// leaseSignatures is what the signature step needs. It is opened before any copy is read, so each copy
// is checked as it arrives (SG91): a copy that is not a batch of this lease under a key in force is
// thrown away, and its node named.
type leaseSignatures struct {
	leaseID        uint64
	genesis        [32]byte
	signers        []keyedSigner
	counter        uint64
	observationKey *hybridkem.PrivateKey
	in             leaseKeyInputs
}

// openLeaseSignatures reads the chain's genesis and the provider's key, and the observation key the
// reports need. It refuses before any read when a file is missing.
func openLeaseSignatures(ctx context.Context, in leaseKeyInputs, rec tenantlogs.Record, leaseID uint64) (leaseSignatures, error) {
	if in.statementPath == "" || in.pinPath == "" || in.keystorePath == "" {
		return leaseSignatures{}, errors.New("the signature check needs --statement, --pin and --observation-keystore")
	}
	provider, err := providerAccount(mustLeaseProvider(rec))
	if err != nil {
		return leaseSignatures{}, err
	}
	endpoints := strings.Split(in.chainRPC, ",")
	client, err := tenantclient.NewFailoverClient(endpoints, make([]byte, tenantkeystore.SeedLen), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return leaseSignatures{}, fmt.Errorf("chain client: %w", err)
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return leaseSignatures{}, fmt.Errorf("read the chain's genesis: %w", err)
	}
	signers, counter, err := readBatchSigners(ctx, client, provider, genesis, in.statementPath, in.pinPath, in.oldStatements, in.acceptChangedKey)
	if err != nil {
		return leaseSignatures{}, err
	}
	observationKey, err := loadObservationKey(in.keystorePath)
	if err != nil {
		return leaseSignatures{}, err
	}
	return leaseSignatures{leaseID: leaseID, genesis: genesis, signers: signers, counter: counter, observationKey: observationKey, in: in}, nil
}

// accept is the check of one copy: it must be a sealed batch whose header names this lease and stream,
// whose name is the one the Agent gives that header, and whose signature verifies under a key in force
// or an older one. Anything else is refused, and the copy does not count (SG91, SG92).
func (sig leaseSignatures) accept(c leaseCopy, data []byte) error {
	if strings.HasSuffix(c.Name, observationbatch.HeadSuffix) {
		return sig.acceptHead(c, data)
	}
	sealed, err := observationbatch.UnmarshalSealed(data)
	if err != nil {
		return fmt.Errorf("not a sealed batch: %w", err)
	}
	if err := batchNameMatches(c.Name, sig.leaseID, sealed.Header); err != nil {
		return err
	}
	if err := observationbatch.CheckDigest(sealed); err != nil {
		return err
	}
	for i := range sig.signers {
		if observationbatch.VerifySignature(sig.signers[i].composite, sealed) == nil {
			return nil
		}
	}
	return errors.New("the batch is not signed under a key of the provider")
}

// acceptHead is the check of one signed head copy: it must be a head of this lease and chain, under the
// name the Agent gives it, and signed under a key of the provider (SG96).
func (sig leaseSignatures) acceptHead(c leaseCopy, data []byte) error {
	h, err := observationbatch.DecodeHead(data)
	if err != nil {
		return fmt.Errorf("not a signed head: %w", err)
	}
	if h.LeaseID != sig.leaseID || h.Genesis != sig.genesis {
		return errors.New("the head is not of this lease and chain")
	}
	label, err := streamLabel(h.Stream)
	if err != nil {
		return err
	}
	cover := "none"
	if h.Covered != nil {
		cover = fmt.Sprintf("%020d", h.Covered.LastSequence)
	}
	want := fmt.Sprintf("observation/%d/%s/%s/head-%020d-%s%s", sig.leaseID, label, hex.EncodeToString(h.Segment[:]), h.Height, cover, observationbatch.HeadSuffix)
	if strings.Contains(c.Name, "_") || c.Name != want {
		return fmt.Errorf("the head's contents do not match its name %q", c.Name)
	}
	for i := range sig.signers {
		if observationbatch.VerifyHead(sig.signers[i].composite, h) == nil {
			return nil
		}
	}
	return errors.New("the head is not signed under a key of the provider")
}

// batchNameMatches checks that a name is observation/<lease>/<stream>/<segment>/<first>.sealed for the
// header it holds. The Agent never writes an underscore in a name, so one is refused (SG92).
func batchNameMatches(name string, leaseID uint64, h observationbatch.Header) error {
	if strings.Contains(name, "_") {
		return errors.New("the name has an underscore, which the Agent never writes")
	}
	label, err := streamLabel(h.Stream)
	if err != nil {
		return err
	}
	want := fmt.Sprintf("observation/%d/%s/%s/%020d.sealed", leaseID, label, hex.EncodeToString(h.Segment.ID[:]), h.FirstSequence)
	if h.LeaseID != leaseID || name != want {
		return fmt.Errorf("the batch's header does not match its name %q", name)
	}
	return nil
}

// batchCopies keeps the copies the signature step reads: sealed batches and signed heads. Other names are
// listed, not read here.
func batchCopies(copies []leaseCopy) []leaseCopy {
	var out []leaseCopy
	for _, c := range copies {
		if strings.HasSuffix(c.Name, ".sealed") || strings.HasSuffix(c.Name, observationbatch.HeadSuffix) {
			out = append(out, c)
		}
	}
	return out
}

// writeSealedFolder writes each accepted name's one content as a numbered .sealed file, so no two
// names can write the same file (SG92). The batch reader reads the folder with its own checks.
func writeSealedFolder(contents leaseContents) (string, error) {
	dir, err := os.MkdirTemp("", "tenantctl-lease-logs-")
	if err != nil {
		return "", err
	}
	n := 0
	for _, named := range contents.Names {
		if len(named.Versions) != 1 || !strings.HasSuffix(named.Name, ".sealed") {
			continue
		}
		file := fmt.Sprintf("%06d.sealed", n)
		n++
		if err := os.WriteFile(filepath.Join(dir, file), named.Versions[0].Data, 0o600); err != nil {
			os.RemoveAll(dir)
			return "", fmt.Errorf("write %s: %w", file, err)
		}
	}
	return dir, nil
}

// checkStreams runs the batch checks on the accepted contents, stream by stream. Both streams are read
// before the result is decided, and it returns the reasons the read is not complete (SG94). A fork or an
// unreadable batch is a hard error. The newest signed head of each stream is compared with the last batch
// read: a head that covers more is a cut at the end (SG96), and the newest head is kept in the progress
// file, so a head that goes back between runs is a hard error.
func (sig leaseSignatures) checkStreams(contents leaseContents) ([]string, error) {
	if err := refuseForks(os.Stdout, contents); err != nil {
		return nil, err
	}
	dir, err := writeSealedFolder(contents)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	// The progress file is the batch reader's, beside the pin: its HeadHeight is the newest head seen.
	path := progressPath(sig.in.pinPath)
	progress, err := readProgress(path)
	if err != nil {
		return nil, err
	}
	genesisHex := hex.EncodeToString(sig.genesis[:])
	var incomplete []string
	var hard error
	for _, stream := range []observationbatch.Stream{observationbatch.StreamStdout, observationbatch.StreamStderr} {
		fmt.Fprintln(os.Stdout, headsLimitation(stream))
		batches, forks, err := readSealedBatchesConsent(dir, sig.leaseID, stream, sig.signers, nil)
		if err != nil {
			hard = keepFirst(hard, err)
			continue
		}
		if len(forks) > 0 {
			reportForks(os.Stderr, forks)
			hard = keepFirst(hard, errors.New("the stream forks: nothing is shown as complete"))
			continue
		}
		report, err := reportSignedLogs(os.Stdout, os.Stderr, sig.observationKey, sig.genesis, batches, sig.counter, time.Now(), sig.in.raw)
		if err != nil {
			hard = keepFirst(hard, err)
			continue
		}
		incomplete = append(incomplete, streamIncomplete(report)...)
		lastBatch, hasBatch := uint64(0), false
		for _, b := range batches {
			if !hasBatch || b.sealed.Header.LastSequence > lastBatch {
				lastBatch, hasBatch = b.sealed.Header.LastSequence, true
			}
		}
		top, topHeight, headed := newestHead(contents, stream)
		label, _ := streamLabel(stream)
		point := findPoint(progress, genesisHex, sig.leaseID, label)
		if headed {
			fmt.Fprintf(os.Stdout, "%s: the newest signed head (height %d) covers sequence %d\n", label, topHeight, top)
		}
		if headed && (!hasBatch || top > lastBatch) {
			incomplete = append(incomplete, fmt.Sprintf("%s: a signed head covers sequence %d, past the last batch read (%d): the end is cut", label, top, lastBatch))
		}
		if !headed && hasBatch {
			incomplete = append(incomplete, fmt.Sprintf("%s: no signed head was read", label))
		}
		if point != nil && point.HeadHeight > 0 && (!headed || topHeight < point.HeadHeight) {
			hard = keepFirst(hard, fmt.Errorf("%s: the newest signed head is behind the one kept from an earlier run: a node or the provider rolled back", label))
		}
		if headed && (point == nil || topHeight > point.HeadHeight) {
			next := verifiedPoint{GenesisHex: genesisHex, LeaseID: sig.leaseID, Stream: label}
			if point != nil {
				next = *point
			}
			next.HeadHeight = topHeight
			setPoint(&progress, next)
		}
	}
	if hard == nil {
		if err := writeProgress(path, progress); err != nil {
			return incomplete, err
		}
	}
	return incomplete, hard
}

// newestHead is the highest covered sequence and the highest height among the verified heads of one stream.
func newestHead(contents leaseContents, stream observationbatch.Stream) (cover, height uint64, found bool) {
	for _, named := range contents.Names {
		if !strings.HasSuffix(named.Name, observationbatch.HeadSuffix) || len(named.Versions) != 1 {
			continue
		}
		h, err := observationbatch.DecodeHead(named.Versions[0].Data)
		if err != nil || h.Stream != stream {
			continue
		}
		if !found || h.Height > height {
			height = h.Height
		}
		if h.Covered != nil && (!found || h.Covered.LastSequence > cover) {
			cover = h.Covered.LastSequence
		}
		found = true
	}
	return cover, height, found
}

// headsLimitation says what this step does with the heads: it compares the newest head with the last batch
// read and keeps the newest head beside the pin. A stream cut at its end is shown only when a head covers
// more than the batches read (SG96).
func headsLimitation(stream observationbatch.Stream) string {
	label, err := streamLabel(stream)
	if err != nil {
		label = "a stream"
	}
	return fmt.Sprintf("the end of %s is checked against its newest signed head only where one is read", label)
}

// streamIncomplete names what keeps one stream from being complete: a declared gap, no closing record,
// or batches under a key no longer in force that nothing confirms.
func streamIncomplete(report logReport) []string {
	var out []string
	if len(report.Gaps) > 0 {
		out = append(out, fmt.Sprintf("%d declared gap(s) in a stream", len(report.Gaps)))
	}
	if !report.ClosingRecord {
		out = append(out, "a stream has no closing record")
	}
	if report.Unconfirmed {
		out = append(out, fmt.Sprintf("batches from sequence %d are under a key no longer in force", report.UnconfirmedFrom))
	}
	return out
}

func keepFirst(first, next error) error {
	if first != nil {
		return first
	}
	return next
}

// leaseExit is the exit decision for the whole read: under --strict every missing piece is exit 6 (SG94).
// Without --strict the reasons are printed and the read is not an error.
func leaseExit(out io.Writer, strict bool, reasons []string) error {
	for _, r := range reasons {
		fmt.Fprintf(out, "incomplete: %s\n", r)
	}
	if strict && len(reasons) > 0 {
		return exitCodeError{code: exitIncomplete, msg: fmt.Sprintf("incomplete: %d reason(s)", len(reasons))}
	}
	return nil
}

// mustLeaseProvider returns the record's provider text; the record is validated before this step.
func mustLeaseProvider(rec tenantlogs.Record) string {
	lease, _ := rec.Lease()
	return lease.Provider
}
