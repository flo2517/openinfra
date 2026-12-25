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
	"sort"
	"strings"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/internal/queueregistry"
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
		// Two copies of one head name are one head: the signature is not deterministic (SG114).
		if strings.HasSuffix(named.Name, observationbatch.HeadSuffix) {
			continue
		}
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
		if len(named.Versions) == 0 {
			continue
		}
		var file string
		switch {
		case strings.HasSuffix(named.Name, observationbatch.HeadSuffix):
			// The batch reader's head reader parses the flat name of each head: "/" becomes "_" (the
			// Agent never writes "_" in a name, so this cannot collide). One version is written (SG114).
			file = strings.ReplaceAll(named.Name, "/", "_")
		case len(named.Versions) == 1 && strings.HasSuffix(named.Name, ".sealed"):
			file = fmt.Sprintf("%06d.sealed", n)
			n++
		default:
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, file), named.Versions[0].Data, 0o600); err != nil {
			os.RemoveAll(dir)
			return "", fmt.Errorf("write %s: %w", file, err)
		}
	}
	return dir, nil
}

// headReadLimit is how many head names a read downloads per stream and segment, newest first (SG112): the
// bound the batch reader uses when it goes down the names until enough heads verify.
const headReadLimit = 12

// selectHeadCopies keeps, for each node, the newest head names of each stream and segment, and drops the
// older ones before any download (SG112, SG117). The limit is per node: one node that lists junk names
// cannot push the other nodes' heads out. Batches are not touched.
func selectHeadCopies(copies []leaseCopy, limit int) []leaseCopy {
	names := map[string][]string{} // group + node -> head names
	for _, c := range copies {
		if !strings.HasSuffix(c.Name, observationbatch.HeadSuffix) {
			continue
		}
		group := c.Name[:strings.LastIndex(c.Name, "/")]
		key := group + "\x00" + c.Node
		names[key] = append(names[key], c.Name)
	}
	keep := map[string]bool{}
	for key, list := range names {
		sort.Sort(sort.Reverse(sort.StringSlice(list)))
		seen := map[string]bool{}
		for _, n := range list {
			if seen[n] {
				continue
			}
			if len(seen) == limit {
				break
			}
			seen[n] = true
			keep[key+"\x00"+n] = true
		}
	}
	var out []leaseCopy
	for _, c := range copies {
		if !strings.HasSuffix(c.Name, observationbatch.HeadSuffix) {
			out = append(out, c)
			continue
		}
		group := c.Name[:strings.LastIndex(c.Name, "/")]
		if keep[group+"\x00"+c.Node+"\x00"+c.Name] {
			out = append(out, c)
		}
	}
	return out
}

// headView is what the nodes served for one stream, checked against the chain (SG115, SG116, SG118, SG119).
type headView struct {
	// Heights is the highest head each node served under the key in force, confirmed by the chain.
	Heights map[string]uint64
	// Retired is the highest head each node served under a retired key, confirmed by the chain: it can
	// show a saved head is still there after a rotation, and never sets a new height (SG118).
	Retired map[string]retiredHead
	// OffChain are the heads under the key in force that the chain does not confirm: signed evidence (SG116).
	OffChain []offChainHead
	// Conflicts are heights where two different heads under the key in force are chain-confirmed (SG119).
	Conflicts []string
}

// offChainHead is a head the chain does not confirm, kept with the nodes that served it.
type offChainHead struct {
	Name   string
	Height uint64
	Data   []byte
	Nodes  []string
}

// serverHeights reads what the nodes served for one stream: the heads under the key in force and under
// retired keys, checked against the chain. Heads above the finalized height cannot be checked yet and are
// not counted.
func serverHeights(contents leaseContents, label string, signers []keyedSigner, genesis [32]byte, leaseID uint64, stream observationbatch.Stream, finalized uint64, rpc queueregistry.RPC) (headView, error) {
	view := headView{Heights: map[string]uint64{}, Retired: map[string]retiredHead{}}
	if len(signers) == 0 {
		return view, nil
	}
	byHeight := map[uint64]map[string]bool{}
	for _, named := range contents.Names {
		if !strings.HasSuffix(named.Name, observationbatch.HeadSuffix) || strings.Split(named.Name, "/")[2] != label {
			continue
		}
		for _, v := range named.Versions {
			h, err := observationbatch.DecodeHead(v.Data)
			if err != nil || h.Genesis != genesis || h.LeaseID != leaseID || h.Stream != stream || !headNameMatches(flatName(named.Name), h, stream) {
				continue
			}
			if h.Height > finalized {
				continue
			}
			under := observationbatch.VerifyHead(signers[0].composite, h) == nil
			if !under && !verifiesUnderAny(h, signers[1:]) {
				continue
			}
			ok, err := headOnChain(rpc, h)
			if err != nil {
				return view, err
			}
			if !ok {
				if under {
					view.OffChain = append(view.OffChain, offChainHead{Name: named.Name, Height: h.Height, Data: v.Data, Nodes: v.Nodes})
				}
				continue
			}
			for _, node := range v.Nodes {
				if under {
					if h.Height > view.Heights[node] {
						view.Heights[node] = h.Height
					}
					if byHeight[h.Height] == nil {
						byHeight[h.Height] = map[string]bool{}
					}
					byHeight[h.Height][string(v.Data)] = true
				} else if h.Height > view.Retired[node].Height {
					view.Retired[node] = retiredHead{Height: h.Height, Hash: h.BlockHash}
				}
			}
		}
	}
	for height, set := range byHeight {
		if len(set) > 1 {
			view.Conflicts = append(view.Conflicts, fmt.Sprintf("the provider signed two different heads at height %d under the key in force, and the chain confirms both: its record was changed", height))
		}
	}
	return view, nil
}

// verifiesUnderAny reports whether a head verifies under one of the keys of earlier counters.
// progressDir is the directory of the progress file and the evidence.
func progressDir(pinPath string) string {
	return filepath.Dir(filepath.Clean(pinPath))
}

// keepOffChainEvidence writes the bytes of heads the chain does not confirm, so that they can be shown later
// (SG116). Each file is named by stream, height and the node that served it.
func keepOffChainEvidence(dir string, leaseID uint64, label string, heads []offChainHead) error {
	evidence := filepath.Join(dir, fmt.Sprintf("logs-evidence-%d", leaseID))
	if err := os.MkdirAll(evidence, 0o700); err != nil {
		return fmt.Errorf("keep the evidence in %s: %w", evidence, err)
	}
	for _, h := range heads {
		node := "unknown"
		if len(h.Nodes) > 0 {
			node = strings.NewReplacer(":", "_", "/", "_").Replace(h.Nodes[0])
		}
		name := filepath.Join(evidence, fmt.Sprintf("%s-off-chain-%020d-%s.head", label, h.Height, node))
		if err := os.WriteFile(name, h.Data, 0o600); err != nil {
			return fmt.Errorf("keep the evidence %s: %w", name, err)
		}
	}
	return nil
}

func verifiesUnderAny(h observationbatch.Head, keys []keyedSigner) bool {
	for _, k := range keys {
		if observationbatch.VerifyHead(k.composite, h) == nil {
			return true
		}
	}
	return false
}

// headGapNodes names the nodes that did not serve a head this run: the nodes that did not answer the
// listing, and the nodes that listed a head and did not give it. While one is down, the progress is not
// saved and no rollback is said (SG113).
func headGapNodes(contents leaseContents, unanswered []string) []string {
	set := map[string]bool{}
	for _, n := range unanswered {
		set[n] = true
	}
	for _, named := range contents.Names {
		if !strings.HasSuffix(named.Name, observationbatch.HeadSuffix) {
			continue
		}
		// A copy that was too large, or failed its check, is not a head the node gave (SG115).
		for _, list := range [][]string{named.Unserved, named.TooLarge, named.Rejected} {
			for _, n := range list {
				set[n] = true
			}
		}
	}
	var out []string
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// checkStreams runs the batch reader's checks on the accepted contents, stream by stream: the batches
// (forks, signatures, gaps), then the heads with the same functions `logs` uses (readHeadsKeyed,
// headsOnChain, reportHeads, applyProgress). Both streams are read before the result is decided. It
// returns the reasons the read is not complete (SG94). headGaps are the nodes that did not serve a head:
// while any is down, nothing is saved and no rollback is said (SG113).
func (sig leaseSignatures) checkStreams(contents leaseContents, headGaps []string) ([]string, error) {
	if err := refuseForks(os.Stdout, contents); err != nil {
		return nil, err
	}
	dir, err := writeSealedFolder(contents)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	rpc := queueregistry.NewHTTPRPC(strings.Split(sig.in.chainRPC, ",")[0])
	finalized, err := queueregistry.NewChainReader(rpc, "").FinalizedHeight()
	if err != nil {
		return nil, fmt.Errorf("read the finalized height: %w", err)
	}
	var incomplete []string
	var hard error
	for _, stream := range []observationbatch.Stream{observationbatch.StreamStdout, observationbatch.StreamStderr} {
		label, err := streamLabel(stream)
		if err != nil {
			return nil, err
		}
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
		heads, refusedHeads, retiredHeads, err := readHeadsKeyed(dir, sig.leaseID, stream, sig.signers[0].composite, sig.genesis, sig.signers[1:])
		if err != nil {
			hard = keepFirst(hard, err)
			continue
		}
		heads, unchecked, offChain, err := headsOnChain(rpc, heads, finalized)
		if err != nil {
			hard = keepFirst(hard, err)
			continue
		}
		if unchecked > 0 {
			incomplete = append(incomplete, fmt.Sprintf("%s: %d head(s) are newer than the finalized height and cannot be checked yet", label, unchecked))
		}
		if retiredHeads > 0 {
			fmt.Fprintf(os.Stderr, "%d signed head(s) under a key that is no longer in force are not used: no later key confirms the batches they cover\n", retiredHeads)
		}
		report.HeadHeight = newestHeight(heads)
		report.HeadBlockHex = newestBlockHex(heads)
		view, err := serverHeights(contents, label, sig.signers, sig.genesis, sig.leaseID, stream, finalized, rpc)
		if err != nil {
			hard = keepFirst(hard, err)
			continue
		}
		farAhead := offChain - len(view.OffChain)
		if farAhead < 0 {
			farAhead = 0
		}
		lines, reasons, findHard := headFindings(heads, refusedHeads+farAhead, len(view.OffChain), report, finalized)
		for _, line := range lines {
			fmt.Fprintln(os.Stdout, line)
		}
		incomplete = append(incomplete, reasons...)
		for _, text := range append(findHard, view.Conflicts...) {
			hard = keepFirst(hard, errors.New(text))
		}
		if len(view.OffChain) > 0 {
			if err := keepOffChainEvidence(progressDir(sig.in.pinPath), sig.leaseID, label, view.OffChain); err != nil {
				hard = keepFirst(hard, err)
			}
		}
		report.NodeHeight = view.Heights
		report.NodeRetired = view.Retired
		if len(headGaps) > 0 {
			incomplete = append(incomplete, fmt.Sprintf("%s: the nodes did not serve their heads: %s; progress is saved with the others' heads and the nodes are named", label, strings.Join(headGaps, ", ")))
		}
		report.SilentNodes = headGaps
		notes, err := applyProgressNotes(progressPath(sig.in.pinPath), sig.genesis, sig.leaseID, label, report, false, os.Stderr)
		for _, note := range notes {
			incomplete = append(incomplete, label+": "+note)
		}
		if err != nil {
			hard = keepFirst(hard, err)
		}
	}
	return incomplete, hard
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

// flatName is the name a node's copy has in the reader's folder: the same name with "/" as "_" (writeSealedFolder).
func flatName(name string) string {
	return strings.ReplaceAll(name, "/", "_")
}
