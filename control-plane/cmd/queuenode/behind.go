package main

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"sync"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuestore"
)

// behindCheckEvery is the period of the behind check for each queue and producer (the default; a flag
// changes it, and tests shorten it). Each one starts at a random offset within the period, so the replicas
// and the queues do not all ask at once.
const behindCheckEvery = 5 * time.Minute

// behindMaxProbes bounds how many queues are probed at the same time.
const behindMaxProbes = 2

// behindCheck runs the behind check until stop closes. A replica that went quiet while the others kept
// going is found here, not only by the next append it refuses: it asks its peers whether a quorum holds the
// entry after its tip, and when one does, it starts the repair for that chain. A quiet, even chain costs
// one probe per period and logs nothing.
func behindCheck(auto *queuenode.AutoRepair, store *queuestore.Store, wiring *repairWiring,
	bundles map[string]*queueregistry.Bundle, every time.Duration, out io.Writer, stop <-chan struct{}) {
	sem := make(chan struct{}, behindMaxProbes)
	var wg sync.WaitGroup
	chains := 0
	for _, b := range bundles {
		chains += len(b.Policy.Producers)
	}
	every = behindPeriod(every, chains)
	for _, b := range bundles {
		for _, pub := range b.Policy.Producers {
			id := compositesig.ShortID(pub)
			wg.Add(1)
			consumers := b.Policy.Consumers
			go func(queueID []byte) {
				defer wg.Done()
				var cursor uint64 // the settle walk's next sequence: it visits the whole chain, a window per round
				offset := time.Duration(rand.Int63n(int64(every)))
				select {
				case <-stop:
					return
				case <-time.After(offset):
				}
				t := time.NewTicker(every)
				defer t.Stop()
				for {
					select {
					case <-stop:
						return
					case <-t.C:
						select {
						case sem <- struct{}{}:
						case <-stop:
							return
						}
						probeBehind(auto, store, wiring, queueID, id, out)
						settleWalk(store, wiring, queueID, id, consumers, &cursor, out)
						<-sem
					}
				}
			}(b.QueueID)
		}
	}
	<-stop
	wg.Wait()
}

// probeBehind asks the peers for the entry after this replica's tip. When a quorum holds it, the repair for
// the chain starts (the repair loop walks it).
func probeBehind(auto *queuenode.AutoRepair, store *queuestore.Store, wiring *repairWiring, queueID []byte, producer [32]byte, out io.Writer) {
	if auto.Tracking(queueID, producer) {
		return // already being repaired, or forked: it costs no probe
	}
	tip := store.Tip(queueID, producer)
	r, err := wiring.repairer(store, queueID, producer)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), queuenode.RepairPeerTimeout*2)
	defer cancel()
	held, absent, gone, err := r.HoldersVerdict(ctx, queueID, producer, tip+1)
	if err != nil {
		return
	}
	if held >= r.W {
		fmt.Fprintf(out, "queue repair: a quorum is ahead of this replica (sequence %d held by %d peers); repair starts\n", tip+1, held)
		auto.NoteBehind(queueID, producer, tip)
		return
	}
	// A quorum says the entry after the tip is not held, and one of them says it was removed by
	// retention. The repair walk then reports the gap instead of the chain staying quiet.
	if absent >= r.W && gone {
		fmt.Fprintf(out, "queue repair: sequence %d is removed by retention on a quorum; the gap is reported\n", tip+1)
		auto.NoteBehind(queueID, producer, tip)
	}
}

// behindPeriod stretches the period with the number of chains. Each probe asks every peer once and takes up
// to RepairPeerTimeout; behindMaxProbes run at a time. So a period holds about
// period*behindMaxProbes/RepairPeerTimeout probes, and the calls to one peer stay at or below
// 60*behindMaxProbes/RepairPeerTimeout a minute: 24 with two probes at a time, under the quarter of a peer's
// 200 repair calls a minute that the probes may use.
func behindPeriod(every time.Duration, chains int) time.Duration {
	need := time.Duration(chains) * queuenode.RepairPeerTimeout / behindMaxProbes
	if need > every {
		return need
	}
	return every
}

// behindEnabled reads --behind-check-every: 0 turns the check off (as --sweep-every does), a negative value is
// refused (QG137: a non-positive period would panic in the random offset and the ticker).
func behindEnabled(every time.Duration) (bool, error) {
	switch {
	case every < 0:
		return false, fmt.Errorf("must not be negative, got %s", every)
	case every == 0:
		return false, nil
	}
	return true, nil
}

// settleWalkWindow bounds one settle round: the sequences asked of the peers at a time.
const settleWalkWindow = 16

// settleSkipLimit bounds how many settled windows one round crosses without asking anyone (QG211): at most this
// many windows, so one round stays short even on a long chain.
const settleSkipLimit = 2048

// settleWalk settles the next window of this chain (ADR-084 Amendment 5, part 2). The cursor moves forward one
// window per period and wraps to the start, so the walk covers the whole chain and not the same oldest
// sequences each round. A round writes only what three providers agree on.
func settleWalk(store *queuestore.Store, wiring *repairWiring, queueID []byte, producer [32]byte,
	consumers [][32]byte, cursor *uint64, out io.Writer) {
	if wiring == nil || len(consumers) == 0 {
		return
	}
	tip := store.Tip(queueID, producer)
	if tip == 0 {
		return
	}
	first := store.FirstHeld(queueID, producer)
	if first == 0 {
		return
	}
	// QG211: cross every settled window in this round (bounded), so the walk does not spend one round per window.
	store.SkipSettledWindows(queueID, producer, consumers, cursor, tip, first, settleWalkWindow, settleSkipLimit)
	// QG211: the walk starts at the first sequence still held, not at 1, so erased sequences cost no probes.
	if *cursor < first || *cursor > tip {
		*cursor = first
	}
	from := *cursor
	count := uint64(settleWalkWindow)
	if tip-from+1 < count {
		count = tip - from + 1
	}
	*cursor = from + count
	// QG211: a window already settled here is not asked again; the cursor has moved on, so the walk still ends.
	if store.WindowSettled(queueID, producer, consumers, from, int(count)) {
		return
	}
	r, err := wiring.repairer(store, queueID, producer)
	if err != nil {
		return
	}
	r.Logf = func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) }
	ctx, cancel := context.WithTimeout(context.Background(), queuenode.RepairPeerTimeout*2)
	defer cancel()
	written, err := r.SettleRound(ctx, queueID, producer, from, int(count), consumers)
	if err != nil {
		fmt.Fprintf(out, "queue settle: sequences %d..%d not settled: %v\n", from, from+count-1, err)
		return
	}
	if written > 0 {
		fmt.Fprintf(out, "queue settle: %d consumer state(s) written from peers' agreement (sequences %d..%d)\n",
			written, from, from+count-1)
	}
}
