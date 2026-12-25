package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// progressVersion is the progress file's format.
const progressVersion = 1

// linkSpan is one verified batch: the sequences it covers and its link.
type linkSpan struct {
	First, Last uint64
	Link        [32]byte
}

// verifiedPoint is the furthest point a read verified for one (genesis, lease, stream).
// LastLinkHex is the link of the batch that holds LastSequence.
type verifiedPoint struct {
	GenesisHex    string `json:"genesis_hex"`
	LeaseID       uint64 `json:"lease_id"`
	Stream        string `json:"stream"`
	FirstSequence uint64 `json:"first_sequence"`
	LastSequence  uint64 `json:"last_sequence"`
	LastLinkHex   string `json:"last_link_hex"`
	// HeadHeight is the highest checked head height seen for this stream. A later read
	// whose newest checked head is lower has lost a head: withheld or rolled back.
	HeadHeight uint64 `json:"head_height,omitempty"`
	// Holders are the nodes that served the saved head. A lower head is explained only when every one
	// of them is silent in a read; a holder that answers without the head is a rollback.
	Holders []string `json:"holders,omitempty"`
	// SilentRuns counts the reads in a row that were explained by silent holders (: after silentRunsLimit,
	// the customer is told to replace the node).
	SilentRuns int `json:"silent_runs,omitempty"`
	// HeadBlockHex is the block hash of the saved head, hex.
	HeadBlockHex string `json:"head_block_hex,omitempty"`
}

// silentRunsLimit is how many reads in a row one silent holder may explain before the customer is told to
// replace it.
const silentRunsLimit = 24

type progressFile struct {
	Version int             `json:"version"`
	Points  []verifiedPoint `json:"points"`
}

// progressPath keeps the progress beside the pin, as its own file.
func progressPath(pinPath string) string {
	return filepath.Clean(pinPath) + ".progress"
}

func readProgress(path string) (progressFile, error) {
	blob, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return progressFile{Version: progressVersion}, nil
	}
	if err != nil {
		return progressFile{}, fmt.Errorf("read the progress file: %w", err)
	}
	var file progressFile
	if err := json.Unmarshal(blob, &file); err != nil {
		return progressFile{}, fmt.Errorf("progress file %s is not valid: %w", path, err)
	}
	if file.Version != progressVersion {
		return progressFile{}, fmt.Errorf("progress file %s is version %d, this reader reads version %d", path, file.Version, progressVersion)
	}
	return file, nil
}

func writeProgress(path string, file progressFile) error {
	blob, err := json.Marshal(file)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".progress-*")
	if err != nil {
		return fmt.Errorf("write the progress file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(blob, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func findPoint(file progressFile, genesisHex string, lease uint64, stream string) *verifiedPoint {
	for i := range file.Points {
		p := &file.Points[i]
		if p.GenesisHex == genesisHex && p.LeaseID == lease && p.Stream == stream {
			return p
		}
	}
	return nil
}

func setPoint(file *progressFile, point verifiedPoint) {
	for i := range file.Points {
		p := &file.Points[i]
		if p.GenesisHex == point.GenesisHex && p.LeaseID == point.LeaseID && p.Stream == point.Stream {
			*p = point
			return
		}
	}
	file.Points = append(file.Points, point)
}

// linkOf returns the link of the verified batch that holds sequence.
func linkOf(spans []linkSpan, sequence uint64) ([32]byte, bool) {
	for _, s := range spans {
		if s.First <= sequence && sequence <= s.Last {
			return s.Link, true
		}
	}
	return [32]byte{}, false
}

// progressAlerts compares this read with the furthest point the reader verified before.
// Each alert is a way the stream now differs from what the tenant has already seen.
//
// With acceptLaterStart, a stream whose start moved forward is accepted: retention removes
// old batches by design. A remembered point that retention removed entirely is then
// accepted too. A shorter stream or a re-sealed point still alerts.
func progressAlerts(prev *verifiedPoint, r logReport, acceptLaterStart bool) []string {
	if prev == nil {
		return nil
	}
	// a head lower than the saved one, explained by silent holders, is not an alarm; the reads that
	// would follow from it (shorter, not verifying, the remembered sequence not found) are not alarms either.
	explained := r.HeadExplained
	if !explained && !r.Started {
		return []string{fmt.Sprintf("the stream no longer verifies at all; it was verified through sequence %d before", prev.LastSequence)}
	}
	var alerts []string
	if r.Started && r.Last < prev.LastSequence {
		if !explained {
			alerts = append(alerts, fmt.Sprintf("the stream is shorter: it was verified through sequence %d before, and ends at %d now", prev.LastSequence, r.Last))
		}
	} else if r.Started {
		link, ok := linkOf(r.Spans, prev.LastSequence)
		retained := acceptLaterStart && r.From > prev.LastSequence
		switch {
		case !ok && retained:
			// Retention removed everything up to the remembered point, by design.
		case !ok && explained:
			// The batch that holds the remembered sequence may be the one a silent holder kept.
		case !ok:
			alerts = append(alerts, fmt.Sprintf("the remembered sequence %d is not in any verified batch", prev.LastSequence))
		case hex.EncodeToString(link[:]) != prev.LastLinkHex:
			alerts = append(alerts, fmt.Sprintf("the stream was sealed differently at sequence %d: its batch link is not the one verified before", prev.LastSequence))
		}
	}
	if !explained && !r.HeadKept && prev.HeadHeight > 0 && r.HeadHeight < prev.HeadHeight {
		alerts = append(alerts, fmt.Sprintf("the newest checked head is at height %d, but a head at height %d was seen before: a head was withheld or the store rolled back", r.HeadHeight, prev.HeadHeight))
	}
	if r.From > prev.FirstSequence && !acceptLaterStart {
		alerts = append(alerts, fmt.Sprintf("the stream now starts at sequence %d, later than the %d it was verified from before (retention may have removed the old batches)", r.From, prev.FirstSequence))
	}
	return alerts
}

// headRegression decides a lower head against the saved holders. It returns alarms when a holder
// answered without the head: a rollback or a withheld head. When every holder is silent in this read, the
// head is explained: nothing is lowered and the holders are named in notes.
func headRegression(prev *verifiedPoint, r logReport) (explained bool, alarms, notes []string, kept bool) {
	if prev == nil || prev.HeadHeight == 0 || len(prev.Holders) == 0 {
		return false, nil, nil, false
	}
	// The silence of the saved holders is decided first, whatever the heads say: a silent holder explains a
	// shorter stream or a stream that no longer verifies, even when another node serves a newer head.
	lower := r.HeadHeight < prev.HeadHeight
	silent := map[string]bool{}
	for _, n := range r.SilentNodes {
		silent[n] = true
	}
	var quiet []string
	for _, h := range prev.Holders {
		if silent[h] {
			quiet = append(quiet, h)
			continue
		}
		if !lower {
			// a holder answers and the head is not lower: nothing to explain, nothing to alarm.
			return false, nil, nil, false
		}
		if r.NodeHeight[h] >= prev.HeadHeight {
			continue
		}
		// after a rotation the saved head is still served, under the key that signed it, as a
		// head the chain confirms; that is the saved head, not a rollback.
		if prev.HeadBlockHex != "" && servesRetired(r.NodeRetired[h], prev.HeadHeight, prev.HeadBlockHex) {
			return false, nil, []string{fmt.Sprintf("the saved head at height %d is still served by %s under a retired key", prev.HeadHeight, h)}, true
		}
		return false, []string{fmt.Sprintf("holder %s answered without its head at height %d: the store rolled back or withheld it", h, prev.HeadHeight)}, nil, false
	}
	if len(quiet) != len(prev.Holders) {
		return false, nil, nil, false
	}
	if !lower {
		return true, nil, []string{fmt.Sprintf("the saved holders %s are silent; a head at or above the saved height is served elsewhere", strings.Join(quiet, ", "))}, false
	}
	notes = append(notes, fmt.Sprintf("the head at height %d is not seen: holders %s are silent; nothing is lowered", prev.HeadHeight, strings.Join(quiet, ", ")))
	return true, nil, notes, false
}

// holdersAt names the nodes whose verified head reaches the height.
func holdersAt(nodeHeight map[string]uint64, height uint64) []string {
	var out []string
	for n, h := range nodeHeight {
		if height > 0 && h >= height {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func union(a, b []string) []string {
	set := map[string]bool{}
	for _, x := range append(append([]string{}, a...), b...) {
		set[x] = true
	}
	var out []string
	for x := range set {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// applyProgress checks a read against the progress file and advances it when the read agrees. Any alert is
// printed on stderr, returns exit code 5, and leaves the progress file unchanged.
func applyProgress(path string, genesis [32]byte, lease uint64, stream string, r logReport, acceptLaterStart bool, stderr io.Writer) error {
	_, err := applyProgressNotes(path, genesis, lease, stream, r, acceptLaterStart, stderr)
	return err
}

// applyProgressNotes is applyProgress with the notes of an explained read: the silent holders, and a node
// that has been silent for silentRunsLimit reads.
func applyProgressNotes(path string, genesis [32]byte, lease uint64, stream string, r logReport, acceptLaterStart bool, stderr io.Writer) ([]string, error) {
	file, err := readProgress(path)
	if err != nil {
		return nil, err
	}
	genesisHex := hex.EncodeToString(genesis[:])
	prev := findPoint(file, genesisHex, lease, stream)
	explained, alarms, notes, kept := headRegression(prev, r)
	if len(alarms) > 0 {
		for _, a := range alarms {
			fmt.Fprintf(stderr, "ALERT: %s\n", a)
		}
		return nil, exitCodeError{code: 5, msg: "the stream changed since it was last read; the progress file is unchanged"}
	}
	r.HeadExplained = explained
	r.HeadKept = kept
	alerts := progressAlerts(prev, r, acceptLaterStart)
	if len(alerts) > 0 {
		for _, a := range alerts {
			fmt.Fprintf(stderr, "ALERT: %s\n", a)
		}
		return nil, exitCodeError{code: 5, msg: "the stream changed since it was last read; the progress file is unchanged"}
	}
	if !r.Started {
		more, err := saveSilentRun(path, file, prev, explained)
		if err != nil {
			return nil, err
		}
		return append(notes, more...), nil
	}
	if prev != nil && acceptLaterStart && r.From > prev.FirstSequence {
		fmt.Fprintf(stderr, "accepted: the stream starts at sequence %d, after the %d remembered; the verified start moves to %d\n",
			r.From, prev.FirstSequence, r.From)
	}
	if explained && prev != nil && r.Last < prev.LastSequence {
		// The batches a silent holder kept are not in this read: nothing is lowered.
		more, err := saveSilentRun(path, file, prev, explained)
		if err != nil {
			return nil, err
		}
		return append(notes, more...), nil
	}
	link, ok := linkOf(r.Spans, r.Last)
	if !ok {
		if explained {
			more, err := saveSilentRun(path, file, prev, explained)
			if err != nil {
				return nil, err
			}
			return append(notes, more...), nil
		}
		return nil, errors.New("progress: the verified point is not in any batch")
	}
	headHeight := r.HeadHeight
	holders := holdersAt(r.NodeHeight, r.HeadHeight)
	silentRuns := 0
	if prev != nil {
		if prev.HeadHeight > headHeight {
			headHeight = prev.HeadHeight
		}
		switch {
		case r.HeadHeight > prev.HeadHeight:
			// the newer head replaces the holders
		case r.HeadHeight == prev.HeadHeight:
			// a node that serves the saved head joins the holders, even while the others are silent: a later
			// rollback of that node must still alarm.
			holders = union(prev.Holders, holders)
		case explained:
			holders = prev.Holders
			silentRuns = prev.SilentRuns + 1
		default:
			holders = prev.Holders
		}
	}
	if silentRuns >= silentRunsLimit {
		for _, h := range prev.Holders {
			notes = append(notes, fmt.Sprintf("node %s has been silent for %d reads: replace it", h, silentRuns))
		}
	}
	blockHex := prev0HeadBlock(prev, r)
	setPoint(&file, verifiedPoint{
		GenesisHex:    genesisHex,
		LeaseID:       lease,
		Stream:        stream,
		FirstSequence: r.From,
		LastSequence:  r.Last,
		LastLinkHex:   hex.EncodeToString(link[:]),
		HeadHeight:    headHeight,
		Holders:       holders,
		SilentRuns:    silentRuns,
		HeadBlockHex:  blockHex,
	})
	if err := writeProgress(path, file); err != nil {
		return nil, err
	}
	return notes, nil
}

// prev0HeadBlock is the block hash of the saved head after this read: the newest checked head's when it is
// at or above the saved height, else the saved one.
func prev0HeadBlock(prev *verifiedPoint, r logReport) string {
	if prev == nil || r.HeadHeight >= prev.HeadHeight {
		if r.HeadBlockHex != "" {
			return r.HeadBlockHex
		}
		if prev != nil {
			return prev.HeadBlockHex
		}
		return ""
	}
	return prev.HeadBlockHex
}

// servesRetired reports whether one of the heads a node served under a retired key is the saved head: the
// same height and the same block hash.
func servesRetired(heads []retiredHead, height uint64, blockHex string) bool {
	for _, rt := range heads {
		if rt.Height == height && hex.EncodeToString(rt.Hash[:]) == blockHex {
			return true
		}
	}
	return false
}

// saveSilentRun saves the count of reads in a row that silent holders explained, before a read returns early:
// the count alone, so that a read with everything down still counts toward the customer's replacement notice.
func saveSilentRun(path string, file progressFile, prev *verifiedPoint, explained bool) ([]string, error) {
	if prev == nil || !explained {
		return nil, nil
	}
	prev.SilentRuns++
	if err := writeProgress(path, file); err != nil {
		return nil, err
	}
	return silentNotice(prev), nil
}

// silentNotice tells the customer to replace the saved holders once their silence has lasted silentRunsLimit reads.
func silentNotice(prev *verifiedPoint) []string {
	if prev.SilentRuns < silentRunsLimit {
		return nil
	}
	var notes []string
	for _, h := range prev.Holders {
		notes = append(notes, fmt.Sprintf("node %s has been silent for %d reads: replace it", h, prev.SilentRuns))
	}
	return notes
}
