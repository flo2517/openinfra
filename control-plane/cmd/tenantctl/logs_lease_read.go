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
	sealed, err := observationbatch.UnmarshalSealed(data)
	if err != nil {
		return fmt.Errorf("not a sealed batch: %w", err)
	}
	if err := batchNameMatches(c.Name, sig.leaseID, sealed.Header); err != nil {
		return err
	}
	for i := range sig.signers {
		if observationbatch.VerifySignature(sig.signers[i].composite, sealed) == nil {
			return nil
		}
	}
	return errors.New("the batch is not signed under a key of the provider")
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

// batchCopies keeps the copies that are batches: heads and other names are listed, not read here.
func batchCopies(copies []leaseCopy) []leaseCopy {
	var out []leaseCopy
	for _, c := range copies {
		if strings.HasSuffix(c.Name, ".sealed") {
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

// checkStreams runs the batch checks on the accepted contents, stream by stream. Both streams are
// read before the result is decided, and it returns the reasons the read is not complete (SG94). A
// fork or an unreadable batch is a hard error.
func (sig leaseSignatures) checkStreams(contents leaseContents) ([]string, error) {
	if err := refuseForks(os.Stdout, contents); err != nil {
		return nil, err
	}
	dir, err := writeSealedFolder(contents)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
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
	}
	return incomplete, hard
}

// headsLimitation says what this reader does not check yet: the signed heads (SG96). A stream whose end
// was deleted, or cut by the nodes or the provider, can look like one still running. The reader says so
// on every run until the heads are read.
func headsLimitation(stream observationbatch.Stream) string {
	label, err := streamLabel(stream)
	if err != nil {
		label = "a stream"
	}
	return fmt.Sprintf("the end of %s is not checked against its signed heads: a stream cut at its end can look like one still running", label)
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
