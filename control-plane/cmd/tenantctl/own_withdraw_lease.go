package main

// Withdrawing a lease's version 1 declaration also withdraws every name it covers.
//
// The gateway closes all of a lease's own names when a version 1 withdrawal arrives (withdrawV1),
// and it keeps the version 1 floor. The command therefore sends the version 1 withdrawal in a pair
// that carries one name's version 2 withdrawal, writes the slot's withdrawal once the gateway
// answers, and withdraws each remaining name of the lease on its own. A lease with no name has
// nothing to pair the withdrawal with, and is refused: its version 1 would stay in force at the
// gateway until it expires, and a new name could open under it.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/gateway"
)

// withdrawHorizon is the validity of the frame of a withdrawal. The withdrawal takes effect at the
// head, so the frame only has to outlive the slot's record of it.
const withdrawHorizon = time.Hour

func runOwnWithdrawLease(args []string, out io.Writer) error {
	f := newOwnFlags("withdraw-lease")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.wallet == "" || *f.genesis == "" || *f.chain == "" || *f.lease == 0 ||
		*f.mailbox == "" || *f.ingressState == "" || *f.intake == "" {
		return errors.New("withdraw-lease needs --wallet, --genesis, --chain, --lease, --mailbox, --ingress-state and --intake")
	}
	ck, err := ownSigner(*f.wallet)
	if err != nil {
		return err
	}
	defer ck.Wipe()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	genesis, err := parseHex32Flag("--genesis", *f.genesis)
	if err != nil {
		return err
	}
	dir, err := ownDir(*f.stateDir)
	if err != nil {
		return err
	}
	_, ls, err := ownAttach(ctx, f, ck, *f.lease)
	if err != nil {
		return err
	}
	account := hex.EncodeToString(ls.Account[:])
	path := ownStatePath(dir, *f.genesis, account)
	st, err := loadOwnState(path, *f.genesis, account)
	if err != nil {
		return err
	}
	lk := strconv.FormatUint(*f.lease, 10)
	var names []string
	for n, nm := range st.Names {
		if nm.Leases[lk] != nil {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return fmt.Errorf("lease %d has no name in the state: the version 1 withdrawal rides in a pair with a name, so with none it is refused. The version 1 declaration ends on its own at its expiry", *f.lease)
	}
	sort.Strings(names)
	first := names[0]
	e := st.Names[first].Leases[lk]
	gatewayB, err := parseHex32Flag("the stored gateway", e.Gateway)
	if err != nil {
		return err
	}

	// The version 1 withdrawal is planned by the slot's own record of this gateway. A settled
	// withdrawal already in the slot is handed back, and no frame is written for it again.
	var sent gateway.IngressDeclaration
	cf := ingressChainFlags{wallet: f.wallet, chainRPC: f.chain, trustRPC: f.trust, genesis: &genesisOptions{Explicit: *f.genesis}}
	plan, err := planIngressSend(ctx, cf, ingressSend{
		mailbox: *f.mailbox, statePath: *f.ingressState, lease: *f.lease, slot: -1,
		validFor: withdrawHorizon, withdraw: true, pairWithdraw: true, gateway: gatewayB, sent: &sent,
	})
	if err != nil {
		return err
	}
	v1 := plan.signed
	if plan.done {
		v1 = sent
	}
	f1, err := encodeIngressFile(v1)
	if err != nil {
		return err
	}
	v2, err := withdrawalDeclaration(ck, st, first, *f.lease, genesis)
	if err != nil {
		return err
	}
	body, err := gateway.EncodeOwnPair(f1, v2)
	if err != nil {
		return err
	}
	status, reply, err := postOwnPair(*f.intake, body)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "lease %d: gateway answered %d to the version 1 withdrawal (name %s): %s\n", *f.lease, status, first, reply)
	if !ownAnswerOK(status) {
		return fmt.Errorf("lease %d: the gateway did not withdraw the lease (%d: %q); the slot is not withdrawn", *f.lease, status, strings.TrimSpace(reply))
	}
	if !strings.Contains(reply, "withdrawn") {
		// The gateway accepted without closing anything: it holds no version 1 declaration of this
		// lease, so there is no route to close here. The mailbox slot can still be withdrawn on its own.
		next := "the mailbox slot is already withdrawn, so nothing else is needed"
		if !plan.done {
			next = fmt.Sprintf("withdraw the mailbox slot with `tenantctl ingress withdraw --slot %d`", plan.slot)
		}
		return fmt.Errorf("lease %d: the gateway holds no version 1 declaration for this lease (it answered %d without a withdrawal), so no route is open for it here; %s. "+
			"The version 1 declaration ends on its own at its expiry", *f.lease, status, next)
	}
	if !plan.done {
		if err := commitIngressSend(ctx, plan); err != nil {
			return fmt.Errorf("the gateway closed the lease's names, but the slot was not withdrawn: %w. Run the command again", err)
		}
	}
	// Every name's version 2 withdrawal is posted alone after the pair, the first name included:
	// the pair's version 1 withdrawal returns before its version 2 is read, so the first name's old
	// version 2 would stay open. Each entry is dropped only once its withdrawal is accepted.
	for _, n := range names {
		v2, err := withdrawalDeclaration(ck, st, n, *f.lease, genesis)
		if err != nil {
			return err
		}
		status, reply, err := postOwnDeclaration(*f.intake, v2)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "lease %d: name %s withdrawn: gateway answered %d: %s\n", *f.lease, n, status, reply)
		if !ownAnswerOK(status) {
			return fmt.Errorf("lease %d: the gateway did not accept the withdrawal of %s (%d)", *f.lease, n, status)
		}
		if err := dropNameEntry(st, path, n, lk); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "lease %d: %d name(s) withdrawn with the version 1 declaration\n", *f.lease, len(names))
	return nil
}

// withdrawalDeclaration signs one name's version 2 withdrawal on the lease: the same name, salt
// and port, a later revision and an expiry at the head, which closes it at once.
func withdrawalDeclaration(ck *compositesig.PrivateKey, st *ownState, name string, lease uint64, genesis [32]byte) ([]byte, error) {
	lk := strconv.FormatUint(lease, 10)
	nm := st.Names[name]
	e := nm.Leases[lk]
	gatewayB, err := parseHex32Flag("the stored gateway", e.Gateway)
	if err != nil {
		return nil, err
	}
	saltB, err := parseHex32Flag("the stored salt", nm.Salt)
	if err != nil {
		return nil, err
	}
	sealed, _, err := ownDeclaration(ck, name, saltB, lease, e.Port, gatewayB, genesis, nextRevision(e.Revision, time.Now()), 1)
	return sealed, err
}

// dropNameEntry removes one lease's entry of a name from the state, and the name once it holds no
// lease, then saves the state.
func dropNameEntry(st *ownState, path, name, lk string) error {
	nm := st.Names[name]
	if nm != nil {
		delete(nm.Leases, lk)
		if len(nm.Leases) == 0 {
			delete(st.Names, name)
		}
	}
	return saveOwnState(path, st)
}
