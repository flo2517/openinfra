package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	// HeadHeight is the highest checked head height seen for this stream (SG18). A later read
	// whose newest checked head is lower has lost a head: withheld or rolled back.
	HeadHeight uint64 `json:"head_height,omitempty"`
	// SilentNodes are the nodes that did not serve their heads in the last saved read, with the head height
	// the store had when each went silent (SG113, option a). They only mark a gap: the saved height never
	// goes down, and a later head regression is not an alarm while a node is silent.
	SilentNodes []silentNode `json:"silent_nodes,omitempty"`
}

type silentNode struct {
	Node        string `json:"node"`
	SinceHeight uint64 `json:"since_height"`
}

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
	if !r.Started {
		return []string{fmt.Sprintf("the stream no longer verifies at all; it was verified through sequence %d before", prev.LastSequence)}
	}
	var alerts []string
	if r.Last < prev.LastSequence {
		alerts = append(alerts, fmt.Sprintf("the stream is shorter: it was verified through sequence %d before, and ends at %d now", prev.LastSequence, r.Last))
	} else {
		link, ok := linkOf(r.Spans, prev.LastSequence)
		retained := acceptLaterStart && r.From > prev.LastSequence
		switch {
		case !ok && retained:
			// Retention removed everything up to the remembered point, by design.
		case !ok:
			alerts = append(alerts, fmt.Sprintf("the remembered sequence %d is not in any verified batch", prev.LastSequence))
		case hex.EncodeToString(link[:]) != prev.LastLinkHex:
			alerts = append(alerts, fmt.Sprintf("the stream was sealed differently at sequence %d: its batch link is not the one verified before", prev.LastSequence))
		}
	}
	// While a node was silent, the newest head may have been on that node: a lower head from the others is a node
	// that is behind, not a rollback. It is named in the output, and no alarm is raised.
	if prev.HeadHeight > 0 && r.HeadHeight < prev.HeadHeight && len(prev.SilentNodes) == 0 {
		alerts = append(alerts, fmt.Sprintf("the newest checked head is at height %d, but a head at height %d was seen before: a head was withheld or the store rolled back", r.HeadHeight, prev.HeadHeight))
	}
	if r.From > prev.FirstSequence && !acceptLaterStart {
		alerts = append(alerts, fmt.Sprintf("the stream now starts at sequence %d, later than the %d it was verified from before (pass --accept-later-start if retention removed the old batches)", r.From, prev.FirstSequence))
	}
	return alerts
}

// applyProgress checks a read against the progress file and advances it when the read
// agrees. Any alert is printed on stderr, returns exit code 5, and leaves the progress
// file unchanged, so the alert repeats until the tenant decides what to do.
func applyProgress(path string, genesis [32]byte, lease uint64, stream string, r logReport, acceptLaterStart bool, stderr io.Writer) error {
	file, err := readProgress(path)
	if err != nil {
		return err
	}
	genesisHex := hex.EncodeToString(genesis[:])
	alerts := progressAlerts(findPoint(file, genesisHex, lease, stream), r, acceptLaterStart)
	if len(alerts) > 0 {
		for _, a := range alerts {
			fmt.Fprintf(stderr, "ALERT: %s\n", a)
		}
		return exitCodeError{code: 5, msg: "the stream changed since it was last read; the progress file is unchanged"}
	}
	if !r.Started {
		return nil
	}
	if prev := findPoint(file, genesisHex, lease, stream); acceptLaterStart && prev != nil && r.From > prev.FirstSequence {
		fmt.Fprintf(stderr, "accepted: the stream starts at sequence %d, after the %d remembered; the verified start moves to %d\n",
			r.From, prev.FirstSequence, r.From)
	}
	link, ok := linkOf(r.Spans, r.Last)
	if !ok {
		return errors.New("progress: the verified point is not in any batch")
	}
	headHeight := r.HeadHeight
	prev := findPoint(file, genesisHex, lease, stream)
	if prev != nil && prev.HeadHeight > headHeight {
		headHeight = prev.HeadHeight
	}
	var silent []silentNode
	for _, node := range r.SilentNodes {
		since := headHeight
		if prev != nil {
			for _, old := range prev.SilentNodes {
				if old.Node == node {
					since = old.SinceHeight
				}
			}
		}
		silent = append(silent, silentNode{Node: node, SinceHeight: since})
	}
	for _, node := range r.SilentNodes {
		fmt.Fprintf(stderr, "silent: node %s did not serve its heads; the progress is saved with the others' heads, from height %d\n", node, headHeight)
	}
	setPoint(&file, verifiedPoint{
		GenesisHex:    genesisHex,
		LeaseID:       lease,
		Stream:        stream,
		FirstSequence: r.From,
		LastSequence:  r.Last,
		LastLinkHex:   hex.EncodeToString(link[:]),
		HeadHeight:    headHeight,
		SilentNodes:   silent,
	})
	return writeProgress(path, file)
}
