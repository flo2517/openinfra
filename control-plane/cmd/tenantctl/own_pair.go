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
	"errors"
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
	if err := checkHTTPSOrLoopback(strings.TrimRight(base, "/")); err != nil {
		return 0, "", errors.New("the intake must be https, or loopback http for tests")
	}
	url := strings.TrimRight(base, "/") + "/v2/pair"
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, gatewayWords(reply), nil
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
	// A renewal saved by an earlier run is sent again, with the same bytes. When it no
	// longer matches, it is dropped and a new one is signed.
	reuse, reuseSlot, saved := pairSavedRenewal(st, gwHex)
	if ok {
		v1 = held
		fmt.Fprintln(out, "version 1 held for this lease and gateway covers the expiry: no new version 1 is signed")
		if st.Renewal != nil {
			if err := pairSetRenewal(in.statePath, in.lease, nil); err != nil {
				return 0, "", err
			}
		}
	} else {
		sendReuse := (*gateway.IngressDeclaration)(nil)
		slot := -1
		if saved {
			sendReuse, slot = &reuse, reuseSlot
			renewal = true
		}
		plan, err = planPairV1(ctx, in, validFor, sendReuse, slot)
		if errors.Is(err, errStaleRenewal) {
			// The saved renewal is replaced by the new one before the gateway is asked, so it is not
			// cleared here: a failed plan (the mailbox does not answer) keeps it.
			fmt.Fprintf(out, "the saved renewal is replaced: %v\n", err)
			renewal = pairHasV1(st, gwHex, in.head)
			plan, err = planPairV1(ctx, in, validFor, nil, -1)
		}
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
	// version 1 already held, asks the gateway first, and the signed renewal is saved before it does.
	firstDeclaration := !ok && !renewal
	if firstDeclaration {
		if err := commitIngressSend(ctx, plan); err != nil {
			return 0, "", err
		}
	}
	if !ok && !firstDeclaration {
		if err := pairSetRenewal(in.statePath, in.lease, &ingressRenewal{
			Key: plan.key, Gateway: gwHex, Declaration: ingressFileOf(plan.signed),
		}); err != nil {
			return 0, "", err
		}
	}
	status, reply, err := postOwnPair(in.intake, body)
	if err != nil {
		return 0, "", err
	}
	if err := pairNotServed(status); err != nil {
		return status, reply, err
	}
	if status == http.StatusNoContent && !ok && !firstDeclaration {
		if err := commitIngressSend(ctx, plan); err != nil {
			return status, reply, err
		}
	}
	if status != http.StatusNoContent && !ok && !firstDeclaration {
		// Any other answer than 204 may still have stored the declaration: the saved renewal is kept,
		// and the next run sends the same bytes again.
		fmt.Fprintf(out, "the gateway answered %d, not 204: the renewal is kept and sent again by the next run\n", status)
	}
	if status == http.StatusNoContent {
		fmt.Fprintf(out, "the declaration is valid until about %s (the earliest of the version 1 expiry, the version 2 expiry and the frame's end)\n",
			pairEarliest(time.Now(), span, validFor).UTC().Format(time.RFC3339))
	}
	return status, reply, nil
}

// planPairV1 plans the version 1 declaration of a pair: a new one, or the saved one sent again.
func planPairV1(ctx context.Context, in pairInputs, validFor time.Duration, reuse *gateway.IngressDeclaration, slot int) (ingressPlan, error) {
	return planIngressSend(ctx, in.chain, ingressSend{
		mailbox: in.mailbox, statePath: in.statePath, lease: in.lease, slot: slot,
		validFor: validFor, gateway: in.gateway, label: pairLabel, port: in.port, expiry: in.expiry,
		reuse: reuse,
	})
}

// pairSavedRenewal returns the saved renewal of this gateway with its slot, if one is saved.
func pairSavedRenewal(st ingressState, gatewayHex string) (gateway.IngressDeclaration, int, bool) {
	if st.Renewal == nil || st.Renewal.Gateway != gatewayHex {
		return gateway.IngressDeclaration{}, -1, false
	}
	d, err := declarationFromFile(st.Renewal.Declaration)
	if err != nil {
		return gateway.IngressDeclaration{}, -1, false
	}
	slot, err := strconv.Atoi(st.Renewal.Key)
	if err != nil || slot < 0 || slot >= ingressSlotCount {
		return gateway.IngressDeclaration{}, -1, false
	}
	return d, slot, true
}

// ownRenewalFinishedCode is the exit code of a run that only finished a saved renewal: the next run,
// for the new expiry, signs a new one.
const ownRenewalFinishedCode = 7

// pendingRenewalFirst returns the saved renewal of this gateway when it is still valid and its expiry
// is not the one asked for: a run finishes it before it signs the new expiry.
func pendingRenewalFirst(statePath string, lease uint64, gatewayHex string, expiry, head uint64) (gateway.IngressDeclaration, bool, error) {
	st, err := loadIngressState(statePath, lease)
	if err != nil {
		return gateway.IngressDeclaration{}, false, err
	}
	saved, _, ok := pairSavedRenewal(st, gatewayHex)
	if !ok || saved.Expiry == expiry || saved.Expiry <= head {
		return gateway.IngressDeclaration{}, false, nil
	}
	return saved, true, nil
}

// pairNotServed explains a 404 for a pair: this gateway has no pair route, so it does not take a
// declaration with a mailbox at all. The customer can't fix that by running again.
func pairNotServed(status int) error {
	if status != http.StatusNotFound {
		return nil
	}
	return errors.New("this gateway does not take a declaration with a mailbox: its pair route is off. Ask the gateway's operator to turn it on (--own-pair with --own-group-consumer); running again will not help")
}

// pairSetRenewal writes the saved renewal of a lease (nil clears it).
func pairSetRenewal(statePath string, lease uint64, r *ingressRenewal) error {
	st, err := loadIngressState(statePath, lease)
	if err != nil {
		return err
	}
	st.Renewal = r
	return saveIngressState(statePath, st)
}
