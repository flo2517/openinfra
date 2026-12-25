package main

// The pair: one command declares a name in both forms the gateway takes. Version 1 is the
// lease's ingress declaration, written to the lease's mailbox slot. Version 2 is the name, sealed
// to the gateway. The two go to the gateway in one request, POST /v2/pair (ownpair.go).
//
// The order follows the page: on a first declaration the slot is written first, because the
// gateway's record takes its container port from the slot; on a renewal the gateway answers first,
// and the slot is written only after its 204, so a failure leaves the old pair working.

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

const (
	// pairLabel is the route label the lease's version 1 slot carries for own names. The gateway
	// reads no label for them, so one fixed label serves every name of the lease.
	pairLabel = "own-pair"
	// pairSecondsPerBlock is the runtime's slot time. Real blocks can only come later (missed
	// slots), so the frame's end gets a margin.
	pairSecondsPerBlock = 3
	// pairMaxSpanBlocks is the longest declaration the tool signs, past the finalized head: 24,000
	// blocks, 20 hours at the slot time.
	pairMaxSpanBlocks = 24000
	// pairMarginPercent scales the span for missed slots: 110 is ten per cent more.
	pairMarginPercent = 110
	// pairFixedMargin is added to every frame's end.
	pairFixedMargin = 10 * time.Minute
)

// pairSpanBlocks is how many blocks the declaration runs past the head. A declaration that ends
// at or behind the head is refused, and so is one longer than pairMaxSpanBlocks.
func pairSpanBlocks(expiry, head uint64) (uint64, error) {
	if expiry <= head {
		return 0, fmt.Errorf("--expiry %d is at or behind the finalized head %d: nothing is sent", expiry, head)
	}
	span := expiry - head
	if span > pairMaxSpanBlocks {
		return 0, fmt.Errorf("--expiry %d is %d blocks past the head %d; the tool signs at most %d blocks (about 20 hours) at a time. Declare again nearer the end, and renew before it ends", expiry, span, head, pairMaxSpanBlocks)
	}
	return span, nil
}

// pairValidFor is how long the slot's frame lives: the span at the slot time, plus the margin for
// missed slots, plus a fixed ten minutes. The mailbox takes at most a day, so the frame is refused
// if it would be longer.
func pairValidFor(span uint64) (time.Duration, error) {
	d := time.Duration(span)*pairSecondsPerBlock*time.Second*pairMarginPercent/100 + pairFixedMargin
	if d > ingressMaxValidFor {
		return 0, fmt.Errorf("the frame would last %s, over the mailbox's %s: declare a shorter span", d, ingressMaxValidFor)
	}
	return d, nil
}

// pairEarliest is the date the declaration stops, about: the expiry block at the slot time, or the
// frame's end, whichever comes first. The frame's end is later by construction, so in practice
// the block sets it; the date says "about", because blocks can run late.
func pairEarliest(now time.Time, span uint64, validFor time.Duration) time.Time {
	block := now.Add(time.Duration(span) * pairSecondsPerBlock * time.Second)
	frame := now.Add(validFor)
	if frame.Before(block) {
		return frame
	}
	return block
}

// pairV1Held returns a stored version 1 declaration of this gateway that still covers the
// declared expiry. When one is held, the same bytes are sent again and no new one is signed.
func pairV1Held(st ingressState, gatewayHex string, expiry, head uint64) (gateway.IngressDeclaration, bool) {
	for n := 0; n < ingressSlotCount; n++ {
		rec, ok := st.Slots[strconv.Itoa(n)]
		if !ok || rec.Withdrawn || rec.Pending || rec.Gateway != gatewayHex {
			continue
		}
		d, err := declarationFromFile(rec.Declaration)
		if err != nil {
			continue
		}
		if d.Expiry >= expiry && d.Expiry > head {
			return d, true
		}
	}
	return gateway.IngressDeclaration{}, false
}

// pairHasV1 reports whether a version 1 declaration of this gateway is in force at the head: not
// withdrawn, not pending, and not expired. Then a new one is a renewal, and the gateway answers
// before the slot is written. Anything else is a first declaration, and the slot is written first:
// the gateway has dropped the port with the last line, and it would refuse the pair.
func pairHasV1(st ingressState, gatewayHex string, head uint64) bool {
	for _, rec := range st.Slots {
		if rec.Gateway != gatewayHex || rec.Withdrawn || rec.Pending {
			continue
		}
		d, err := declarationFromFile(rec.Declaration)
		if err == nil && d.Expiry > head {
			return true
		}
	}
	return false
}

// postOwnPair sends a pair to the gateway's intake (POST /v2/pair).
func postOwnPair(base string, body []byte) (int, string, error) {
	url := strings.TrimRight(base, "/") + "/v2/pair"
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, strings.TrimSpace(string(reply)), nil
}

// pairInputs are the lease and the chain facts the pair is built on.
type pairInputs struct {
	intake    string // the gateway's intake base URL
	lease     uint64
	head      uint64
	gateway   [32]byte
	port      uint16
	expiry    uint64
	sealed    []byte // the version 2 declaration, sealed to the gateway
	statePath string
	mailbox   string
	chain     ingressChainFlags
}

// pairDeclare sends the pair and, in the order the page sets, the version 1 slot write. It returns
// the gateway's status as the caller reports it for a version 2 declaration.
func pairDeclare(ctx context.Context, in pairInputs, out io.Writer) (int, string, error) {
	span, err := pairSpanBlocks(in.expiry, in.head)
	if err != nil {
		return 0, "", err
	}
	validFor, err := pairValidFor(span)
	if err != nil {
		return 0, "", err
	}
	st, err := loadIngressState(in.statePath, in.lease)
	if err != nil {
		return 0, "", err
	}
	gwHex := hex.EncodeToString(in.gateway[:])
	var v1 gateway.IngressDeclaration
	var plan ingressPlan
	held, ok := pairV1Held(st, gwHex, in.expiry, in.head)
	renewal := pairHasV1(st, gwHex, in.head)
	if ok {
		v1 = held
		fmt.Fprintln(out, "version 1 held for this lease and gateway covers the expiry: no new version 1 is signed")
	} else {
		plan, err = planIngressSend(ctx, in.chain, ingressSend{
			mailbox: in.mailbox, statePath: in.statePath, lease: in.lease, slot: -1,
			validFor: validFor, gateway: in.gateway, label: pairLabel, port: in.port, expiry: in.expiry,
		})
		if err != nil {
			return 0, "", err
		}
		v1 = plan.signed
	}
	f1, err := encodeIngressFile(v1)
	if err != nil {
		return 0, "", err
	}
	body, err := gateway.EncodeOwnPair(f1, in.sealed)
	if err != nil {
		return 0, "", err
	}
	// First declaration: the slot is written first, then the gateway is asked. A renewal, or a
	// version 1 already held, asks the gateway first.
	firstDeclaration := !ok && !renewal
	if firstDeclaration {
		if err := commitIngressSend(ctx, plan); err != nil {
			return 0, "", err
		}
	}
	status, reply, err := postOwnPair(in.intake, body)
	if err != nil {
		return 0, "", err
	}
	if status == http.StatusNoContent && !ok && !firstDeclaration {
		if err := commitIngressSend(ctx, plan); err != nil {
			return status, reply, err
		}
	}
	if status == http.StatusNoContent {
		fmt.Fprintf(out, "the declaration is valid until about %s (the earliest of the version 1 expiry, the version 2 expiry and the frame's end)\n",
			pairEarliest(time.Now(), span, validFor).UTC().Format(time.RFC3339))
	}
	return status, reply, nil
}
