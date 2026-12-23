package queuenode

import (
	"os"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
)

// settableRegistry is a finalized head whose height a test can move, including
// backwards, as a lagging or lying replica would answer.
type settableRegistry struct{ h *uint64 }

func (r settableRegistry) Queue(_, _ [32]byte) (queueregistry.Record, error) {
	return queueregistry.Record{}, nil
}
func (r settableRegistry) FinalizedHeight() (uint64, error) { return *r.h, nil }

// QR3: a lower finalized height never lowers the floor, and the floor is the
// height the gate and the answer use.
func TestFinalizedHeightNeverGoesDown(t *testing.T) {
	dir := t.TempDir()
	floor, err := openHeightFloor(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := uint64(100)
	n := &Node{cfg: Config{Registry: settableRegistry{h: &h}}, floor: floor}
	if got, err := n.finalHeight(); err != nil || got != 100 {
		t.Fatalf("height 100: got %d %v", got, err)
	}
	h = 50 // a replica answers lower
	if got, err := n.finalHeight(); err != nil || got != 100 {
		t.Fatalf("a lower read must not lower the floor: got %d %v", got, err)
	}
}

// QR3: the floor survives a restart, so a restarted node does not forget the
// height it had reached.
func TestHeightFloorSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	floor, err := openHeightFloor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := floor.observe(100); err != nil {
		t.Fatal(err)
	}
	again, err := openHeightFloor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := again.observe(50); got != 100 {
		t.Fatalf("after restart the floor is %d, want 100", got)
	}
}

// A malformed floor file stops the node: it does not guess a height.
func TestMalformedHeightFloorRefusesToOpen(t *testing.T) {
	dir := t.TempDir()
	if _, err := openHeightFloor(dir); err != nil {
		t.Fatal(err)
	}
	if err := writeTestFile(dir+"/"+heightFileName, "not a number\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := openHeightFloor(dir); err == nil {
		t.Fatal("a malformed floor file must refuse to open")
	}
}

func writeTestFile(path, s string) error {
	return os.WriteFile(path, []byte(s), 0o600)
}
