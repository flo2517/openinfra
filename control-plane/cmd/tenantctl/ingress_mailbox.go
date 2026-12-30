package main

// tenantctl ingress publish|slots|unpublish (ADR-069 Amendment 5, section 3a).
//
// The tenant names the gateways that may reach its container. Each declaration is signed
// by the tenant's composite key, sealed to the provider's encryption key, wrapped in a frame
// that the lease's consumer (the wallet) signs, and PUT to one of the lease's four mailbox
// slots, /envelopes/{lease}/ingress/{slot}. The composite key never leaves this machine.
//
// Revisions only go up. Each new revision is above what the mailbox holds for the slot and
// above what this tool wrote before. The mailbox keeps a slot's floor while the lease lives,
// so a lost local state file cannot bring an older declaration back: the clock part of the
// revision is already above anything written earlier.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/pkg/tenantclient"
)

const (
	// ingressSlotCount is the number of declaration slots a lease has (section 3a).
	ingressSlotCount = int(envelopesig.IngressSlots)
	// ingressMaxFrameBytes is one frame, sealed (section 3a: 8 KiB).
	ingressMaxFrameBytes = 8 << 10
	// ingressMaxValidFor is the longest a frame may run from now (the mailbox's one day).
	ingressMaxValidFor = 24 * time.Hour
	// ingressDefaultValidFor is how long a published frame runs unless --valid-for says otherwise.
	ingressDefaultValidFor = 12 * time.Hour
	// ingressEmptyReply is the mailbox's answer for a slot it holds nothing in.
	ingressEmptyReply = "mailbox holds no declaration in this slot"
)

// ingressSlotRecord is what this tool remembers about one slot: the gateway it declared, the
// last revision it wrote, and the signed declaration (for a withdrawal, which replaces it).
type ingressSlotRecord struct {
	Gateway   string `json:"gateway"`
	Revision  uint64 `json:"revision"`
	NotAfter  uint64 `json:"not_after,omitempty"`
	Withdrawn bool   `json:"withdrawn,omitempty"`
	// Pending is set before the PUT and cleared once the mailbox accepts it. A PUT that
	// timed out leaves the record pending, so it can still be withdrawn.
	Pending     bool        `json:"pending,omitempty"`
	Declaration ingressFile `json:"declaration"`
}

// ingressState is the tenant's local record of one lease's slots. It holds no key.
type ingressState struct {
	Lease uint64                       `json:"lease"`
	Slots map[string]ingressSlotRecord `json:"slots"`
	// Renewal is a renewal's signed version 1 declaration, saved before the gateway is asked. A run
	// cut after the gateway answered sends the same bytes again. It is cleared once the mailbox
	// has accepted the slot, or once the gateway refuses it.
	Renewal *ingressRenewal `json:"renewal,omitempty"`
}

// ingressRenewal is the saved renewal: the slot it is for, the gateway, and the signed declaration.
type ingressRenewal struct {
	Key         string      `json:"key"`
	Gateway     string      `json:"gateway"`
	Declaration ingressFile `json:"declaration"`
}

// errStaleRenewal means a saved renewal can no longer be sent: it expired, or the lease, the key,
// the port or the expiry changed since it was signed. The caller drops it and signs a new one.
var errStaleRenewal = errors.New("the saved renewal no longer matches the lease, the key or the expiry")

func loadIngressState(path string, lease uint64) (ingressState, error) {
	st := ingressState{Lease: lease, Slots: map[string]ingressSlotRecord{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	var got ingressState
	if err := json.Unmarshal(raw, &got); err != nil {
		return st, fmt.Errorf("the state file %s: %w", path, err)
	}
	if got.Lease != 0 && got.Lease != lease {
		return st, fmt.Errorf("the state file %s is for lease %d, not lease %d", path, got.Lease, lease)
	}
	if got.Slots == nil {
		got.Slots = map[string]ingressSlotRecord{}
	}
	got.Lease = lease
	return got, nil
}

func saveIngressState(path string, st ingressState) error {
	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeStateAtomic(path, append(blob, '\n'))
}

// ingressRevisionSlackMillis bounds how far above the clock a revision may sit. A floor
// beyond it is refused, so nothing pushes the tenant toward the top of the u64 range.
const ingressRevisionSlackMillis = 24 * 3600 * 1000

// ingressRevision picks a revision above floor, the highest revision held for any slot of the
// lease (the Agent keeps a floor per gateway, so a gateway may move slots), and not below the clock.
func ingressRevision(nowMillis, floor uint64) (uint64, error) {
	if floor > nowMillis+ingressRevisionSlackMillis {
		return 0, fmt.Errorf("a revision %d is recorded far ahead of this clock (%d ms). No declaration is sent: check the clock and the state file", floor, nowMillis)
	}
	if floor+1 > nowMillis {
		return floor + 1, nil
	}
	return nowMillis, nil
}

// ingressBuild is one declaration turned into the bytes the mailbox receives.
type ingressBuild struct {
	Genesis     [32]byte
	Lease       uint64
	Slot        uint8
	Revision    uint64
	NotAfter    uint64 // unix seconds
	Declaration gateway.IngressDeclaration
	Provider    *hybridkem.PublicKey
	Consumer    ed25519.PrivateKey
}

// buildIngressFrame seals a signed declaration to the provider, frames it under the
// consumer's signature and signs the PUT. Every check the mailbox makes that the tenant can
// make is made here first.
func buildIngressFrame(b ingressBuild) (frame, put []byte, err error) {
	consumer := b.Consumer.Public().(ed25519.PublicKey)
	if !bytes.Equal(b.Declaration.Account[:], consumer) {
		return nil, nil, errors.New("the declaration is not signed by the lease's consumer")
	}
	if b.Declaration.Revision != b.Revision || b.Declaration.Lease != b.Lease || b.Declaration.Genesis != b.Genesis {
		return nil, nil, errors.New("the declaration does not match its frame (revision, lease or genesis)")
	}
	if err := gateway.VerifyDeclaration(b.Declaration); err != nil {
		return nil, nil, fmt.Errorf("the signed declaration does not verify: %w", err)
	}
	payload, err := gateway.EncodeDeclarationPayload(b.Declaration)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := hybridkem.Seal(b.Provider, envelopesig.IngressSealInfo(b.Genesis, b.Lease, b.Slot), payload)
	if err != nil {
		return nil, nil, fmt.Errorf("seal the declaration to the provider: %w", err)
	}
	frame = envelopesig.SignIngressFrame(b.Consumer, b.Genesis, b.Lease, b.Slot, b.Revision, b.NotAfter, sealed)
	if len(frame) > ingressMaxFrameBytes {
		return nil, nil, fmt.Errorf("the frame is %d bytes, over the mailbox's %d", len(frame), ingressMaxFrameBytes)
	}
	put = envelopesig.IngressDeclaration.SignPut(b.Consumer, b.Genesis, b.Lease, frame)
	return frame, put, nil
}

// withdrawalOf is the same declaration with a later revision and an expiry at the finalized
// head, so the Agent stops the route when it reads it.
func withdrawalOf(d gateway.IngressDeclaration, revision, head uint64) gateway.IngressDeclaration {
	d.Revision = revision
	d.Expiry = head
	return d
}

// ingressSlotURL is one slot's route on the mailbox.
func ingressSlotURL(mailbox string, lease uint64, slot int) (string, error) {
	if err := checkHTTPSOrLoopback(mailbox); err != nil {
		return "", err
	}
	base := strings.TrimRight(mailbox, "/")
	return base + "/envelopes/" + strconv.FormatUint(lease, 10) + "/ingress/" + strconv.Itoa(slot), nil
}

// checkHTTPSOrLoopback accepts https, or http to exactly 127.0.0.1 or localhost. It parses the
// URL, so a host such as 127.0.0.1.example.com is refused.
func checkHTTPSOrLoopback(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("the mailbox must be an absolute URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host := u.Hostname(); host == "127.0.0.1" || host == "localhost" {
			return nil
		}
	}
	return errors.New("the mailbox must be https, or loopback http for tests")
}

// errHeldUnderOtherKey says a held frame does not verify under this wallet's key. After a key change it can be a
// frame of the replaced key (ignoreReplacedKeyFrame).
var errHeldUnderOtherKey = errors.New("the frame is held under a key other than this wallet's")

// verifyIngressView checks a frame the mailbox returned, against this wallet, before its
// revision is used: a frame that does not verify is not counted.
func verifyIngressView(v ingressSlotView, genesis [32]byte, lease uint64, consumer [32]byte) error {
	if !v.Held {
		return nil
	}
	parsed, ok := envelopesig.VerifyIngressFrame(genesis, lease, consumer, v.Frame)
	if !ok {
		return errHeldUnderOtherKey
	}
	if int(parsed.Slot) != v.Slot {
		return errors.New("the frame is signed for another slot")
	}
	return nil
}

// ignoreReplacedKeyFrame lets a slot held under another key pass once the account changed its key, and leaves its
// revision out: the mailbox and the Agent count revisions per key, and whoever held the replaced key may have
// written any number there. While the account signs for itself, such a frame stays an error.
func ignoreReplacedKeyFrame(v *ingressSlotView, err error, keyChanged bool) error {
	if keyChanged && errors.Is(err, errHeldUnderOtherKey) {
		v.Revision = 0
		return nil
	}
	return err
}

// ingressSlotView is what the mailbox holds in one slot. Its gateway is sealed and not shown.
type ingressSlotView struct {
	Slot     int
	Held     bool
	Revision uint64
	NotAfter uint64
	Frame    []byte
}

func getIngressSlot(ctx context.Context, client *http.Client, mailbox string, lease uint64, slot int) (ingressSlotView, error) {
	v := ingressSlotView{Slot: slot}
	url, err := ingressSlotURL(mailbox, lease, slot)
	if err != nil {
		return v, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return v, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return v, fmt.Errorf("read slot %d from the mailbox: %w", slot, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, ingressMaxFrameBytes+1))
	if err != nil {
		return v, fmt.Errorf("read slot %d from the mailbox: %w", slot, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if len(body) > ingressMaxFrameBytes {
			return v, fmt.Errorf("slot %d: the mailbox returned more than %d bytes", slot, ingressMaxFrameBytes)
		}
		_, _, parsed, ok := envelopesig.ParseIngressFrame(body)
		if !ok {
			return v, fmt.Errorf("slot %d: the mailbox returned something that is not an ingress frame", slot)
		}
		v.Held, v.Revision, v.NotAfter, v.Frame = true, parsed.Revision, parsed.NotAfter, body
		return v, nil
	case http.StatusNotFound:
		if strings.Contains(string(body), ingressEmptyReply) {
			return v, nil
		}
		return v, fmt.Errorf("slot %d: the mailbox does not serve declarations (HTTP 404: %s)", slot, strings.TrimSpace(string(body)))
	case http.StatusGone:
		return v, errors.New("the lease has ended; the mailbox deleted its declarations")
	}
	return v, fmt.Errorf("slot %d: the mailbox answered HTTP %d: %s", slot, resp.StatusCode, strings.TrimSpace(string(body)))
}

// putIngressSlot sends one frame and returns the mailbox's status and its short reply.
func putIngressSlot(ctx context.Context, client *http.Client, mailbox string, lease uint64, slot int, frame, put []byte) (int, string, error) {
	url, err := ingressSlotURL(mailbox, lease, slot)
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(frame))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(envelopesig.SignatureHeader, hex.EncodeToString(put))
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("put slot %d to the mailbox: %w", slot, err)
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return resp.StatusCode, strings.TrimSpace(string(reply)), nil
}

// ingressRefusal maps one mailbox refusal to what the tenant should do about it.
type ingressRefusal struct {
	status   int
	contains string
	plain    string
}

// ingressRefusals match the mailbox's named refusals (mailbox/ingress.go), by status and text.
var ingressRefusals = []ingressRefusal{
	{http.StatusConflict, "later revision", "the slot already holds this revision or a later one. The number must go up: leave --revision out, or pick a larger one."},
	{http.StatusConflict, "terminal", "the lease has ended (Completed or Expired), so its declarations can no longer change."},
	{http.StatusBadRequest, "earlier than the slot's earlier frames", "this frame ends sooner than an earlier frame in the same slot, and the mailbox keeps each slot's latest end. Use a --valid-for at least as long as the last one."},
	{http.StatusBadRequest, "beyond the maximum lifetime", "the frame would last more than one day. Use --valid-for of 24 hours or less."},
	{http.StatusBadRequest, "has already passed", "the frame had already expired when the mailbox read it. Check the clock, or use a longer --valid-for."},
	{http.StatusBadRequest, "must match the route", "the frame is signed for another slot than the one it was sent to. This is a bug in this tool."},
	{http.StatusBadRequest, "not a well-formed", "the frame is malformed. This is a bug in this tool, not a problem with the lease."},
	{http.StatusForbidden, "only the lease's consumer", "this wallet is not the lease's consumer, so the mailbox will not take its declarations. Use the wallet that rents the lease."},
	{http.StatusForbidden, "does not verify", "the signature does not verify against the lease's consumer. Check --wallet, the lease id and the chain's genesis."},
	{http.StatusNotFound, "lease does not exist", "the mailbox does not know this lease in finalized state yet, or the lease id is wrong."},
	{http.StatusNotFound, "", "the mailbox does not serve declarations at this route. It may not have them enabled."},
	{http.StatusRequestEntityTooLarge, "", "the frame is over 8 KiB, which the mailbox refuses."},
	{http.StatusTooManyRequests, "", "this wallet already holds the mailbox's maximum number of leases with declarations. Withdraw one first, or ask the mailbox operator for a higher limit."},
	{http.StatusServiceUnavailable, "", "the mailbox is full or could not read the chain. Nothing was stored; try again later."},
}

// explainIngressRefusal says in plain words why the mailbox refused a frame.
func explainIngressRefusal(status int, reply string) string {
	for _, r := range ingressRefusals {
		if r.status == status && (r.contains == "" || strings.Contains(reply, r.contains)) {
			return r.plain
		}
	}
	return fmt.Sprintf("the mailbox refused the declaration (HTTP %d): %s", status, reply)
}

// ingressChain is what the tenant reads from chain, all at one finalized head.
type ingressChain struct {
	genesis  [32]byte
	head     uint64
	headHash string
	lease    tenantclient.FinalizedLease
	provider *hybridkem.PublicKey
	// The wallet's keys are read only after the genesis is pinned, in readIngressChain.
	seed     []byte
	consumer ed25519.PrivateKey
	ck       *compositesig.PrivateKey
}

// ingressChainFlags are the flags every mailbox command shares.
type ingressChainFlags struct {
	wallet   *string
	chainRPC *string
	trustRPC *bool
	genesis  *genesisOptions
}

// readIngressChain reads the genesis, the head, the lease and the provider's encryption key.
// The lease's consumer must be the wallet's account.
func readIngressChain(ctx context.Context, f ingressChainFlags, leaseID uint64) (ingressChain, error) {
	var out ingressChain
	endpoints, err := tenantclient.ParseEndpoints(*f.chainRPC)
	if err != nil {
		return out, fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *f.trustRPC, os.Stderr); err != nil {
		return out, err
	}
	seed, err := loadWalletSeed(*f.wallet)
	if err != nil {
		return out, err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		zeroBytes(seed)
		return out, err
	}
	out.genesis, err = resolveSigningGenesis(ctx, client, *f.wallet, *f.genesis, os.Stderr)
	if err != nil {
		zeroBytes(seed)
		return out, fmt.Errorf("the signatures bind the chain's genesis: %w", err)
	}
	out.seed = seed
	out.consumer = ed25519.NewKeyFromSeed(seed)
	out.ck, err = loadWalletComposite(*f.wallet)
	if err != nil {
		out.wipe()
		return out, err
	}
	out.headHash, err = client.FinalizedHead(ctx)
	if err != nil {
		return out, fmt.Errorf("read the finalized head: %w", err)
	}
	out.head, err = finalizedHeadNumberAt(ctx, client, out.headHash)
	if err != nil {
		return out, err
	}
	var found bool
	out.lease, found, err = client.LeaseAt(ctx, leaseID, out.headHash)
	if err != nil {
		return out, fmt.Errorf("read lease %d: %w", leaseID, err)
	}
	if !found {
		return out, fmt.Errorf("lease %d does not exist at the finalized head: nothing is sent", leaseID)
	}
	// After a rotation the wallet acts for its account: the lease's consumer is that account (ADR-045 Amendment 12).
	if err := client.ActForItsAccount(ctx); err != nil {
		out.wipe()
		return out, err
	}
	if out.lease.Consumer != client.Account() {
		out.wipe()
		return out, errors.New("the wallet is not this lease's consumer: nothing is sent")
	}
	encBytes, found, err := client.EncryptionKeyAt(ctx, out.lease.Provider, out.headHash)
	if err != nil {
		return out, fmt.Errorf("read the provider's encryption key: %w", err)
	}
	if !found {
		return out, errors.New("the provider has no published encryption key: a declaration cannot be sealed to it")
	}
	out.provider, err = hybridkem.NewPublicKey(encBytes)
	if err != nil {
		return out, fmt.Errorf("the provider's encryption key: %w", err)
	}
	return out, nil
}

// wipe zeroes the wallet's key material.
func (c ingressChain) wipe() {
	zeroBytes(c.seed)
	if c.ck != nil {
		c.ck.Wipe()
	}
}

// ingressSend is one publish or withdrawal.
type ingressSend struct {
	mailbox   string
	statePath string
	lease     uint64
	slot      int // -1: choose
	revision  uint64
	validFor  time.Duration
	withdraw  bool
	// reuse, when set, is a saved declaration sent again instead of a new one signed. The
	// revision, the slot and the signature are kept; only the frame is built again.
	reuse *gateway.IngressDeclaration
	// publish only
	gateway [32]byte
	label   string
	port    uint16
	expiry  uint64
	// pairWithdraw: the version 1 withdrawal of a lease's names (own-domain). Its expiry is 1, so the
	// gateway reads it as a withdrawal at any head and not as an opening one block ahead.
	pairWithdraw bool
	// sent, when set, receives the signed declaration the mailbox slot carries. The caller
	// sends the same declaration to the gateway's intake, so the two places never disagree.
	sent *gateway.IngressDeclaration
}

// runIngressSend is the shared path of publish and unpublish.
// ingressPlan is what planning an ingress send decides: the slot, the revision, the signed
// declaration, its frame and the PUT. Nothing is written until commitIngressSend runs.
type ingressPlan struct {
	done       bool // nothing to send: a withdrawal already settled in the mailbox
	s          ingressSend
	state      ingressState
	views      []ingressSlotView
	slot       int
	key        string
	revision   uint64
	signed     gateway.IngressDeclaration
	gatewayHex string
	frame, put []byte
	notAfter   uint64
	head       uint64
	hadRecord  bool
	record     ingressSlotRecord
	hadPrev    bool
	prevRecord ingressSlotRecord
}

// planIngressSend reads the chain and the mailbox, chooses the slot and the revision, and signs
// and frames the declaration. It writes nothing.
func planIngressSend(ctx context.Context, cf ingressChainFlags, s ingressSend) (ingressPlan, error) {
	if s.validFor <= 0 || s.validFor > ingressMaxValidFor {
		return ingressPlan{}, fmt.Errorf("--valid-for must be above zero and at most %s", ingressMaxValidFor)
	}
	if s.statePath == "" {
		return ingressPlan{}, errors.New("--state is required: it keeps the revisions and the gateway of each slot")
	}
	step := func(format string, args ...any) { fmt.Printf("step: "+format+"\n", args...) }
	chain, err := readIngressChain(ctx, cf, s.lease)
	if err != nil {
		return ingressPlan{}, err
	}
	defer chain.wipe()
	step("1/7 genesis pinned, lease %d read at block %d, consumer matches the wallet", s.lease, chain.head)
	consumerKey, ck := chain.consumer, chain.ck
	consumer := [32]byte(consumerKey.Public().(ed25519.PublicKey))
	if !s.withdraw {
		if chain.lease.State != leaseStateActive {
			return ingressPlan{}, fmt.Errorf("lease %d is not active (state %d): nothing is sent", s.lease, chain.lease.State)
		}
		if chain.head >= uint64(chain.lease.End) {
			return ingressPlan{}, fmt.Errorf("lease %d ended at block %d; the finalized head is %d: nothing is sent", s.lease, chain.lease.End, chain.head)
		}
		if s.expiry <= chain.head {
			return ingressPlan{}, fmt.Errorf("--expiry %d is at or behind the finalized head %d: nothing is sent", s.expiry, chain.head)
		}
		if s.expiry-chain.head > gateway.MaxIngressExpiryBlocks {
			return ingressPlan{}, fmt.Errorf("--expiry %d is more than %d blocks past the head %d", s.expiry, gateway.MaxIngressExpiryBlocks, chain.head)
		}
	}

	state, err := loadIngressState(s.statePath, s.lease)
	if err != nil {
		return ingressPlan{}, err
	}
	views := make([]ingressSlotView, ingressSlotCount)
	for n := 0; n < ingressSlotCount; n++ {
		views[n], err = getIngressSlot(ctx, &http.Client{Timeout: 15 * time.Second}, s.mailbox, s.lease, n)
		if err != nil {
			return ingressPlan{}, err
		}
		err := verifyIngressView(views[n], chain.genesis, s.lease, consumer)
		if err := ignoreReplacedKeyFrame(&views[n], err, chain.lease.Consumer != consumer); err != nil {
			return ingressPlan{}, fmt.Errorf("slot %d: %w; nothing is sent", n, err)
		}
	}
	nowMillis := uint64(time.Now().UnixMilli())
	nowUnix := uint64(time.Now().Unix())

	// The highest revision held for any slot, in the mailbox (verified above) or in this tool's
	// state. A new revision must be above all of them, not only the chosen slot's.
	var floor uint64
	for n := 0; n < ingressSlotCount; n++ {
		if views[n].Held {
			floor = max64(floor, views[n].Revision)
		}
		if r, ok := state.Slots[strconv.Itoa(n)]; ok {
			floor = max64(floor, r.Revision)
		}
	}

	slot, err := chooseIngressSlot(s, state, views, nowUnix)
	if err != nil {
		return ingressPlan{}, err
	}
	key := strconv.Itoa(slot)
	record, hadRecord := state.Slots[key]
	prevRecord, hadPrevRecord := state.Slots[key]

	revision := s.revision
	if s.reuse != nil {
		if err := checkReusedDeclaration(*s.reuse, s, chain.genesis, consumer, chain.head, floor); err != nil {
			return ingressPlan{}, err
		}
		revision = s.reuse.Revision
	} else if revision == 0 {
		revision, err = ingressRevision(nowMillis, floor)
		if err != nil {
			return ingressPlan{}, err
		}
	} else if revision <= floor {
		return ingressPlan{}, fmt.Errorf("--revision %d is not above the highest revision held for this lease (%d): the mailbox would refuse it", revision, floor)
	}

	var d gateway.IngressDeclaration
	var gatewayHex string
	if s.withdraw {
		if !hadRecord {
			return ingressPlan{}, fmt.Errorf("slot %d holds no declaration this tool wrote: nothing to withdraw", slot)
		}
		// A withdrawal whose PUT did not finish is still pending: the mailbox may hold it, so
		// it can be sent again. Only a settled withdrawal answers "already withdrawn".
		if record.Withdrawn && !record.Pending {
			// Settled in the mailbox already. Running again must still reach the gateway, so the
			// stored withdrawal is handed to the caller, and no frame is sent.
			stored, err := declarationFromFile(record.Declaration)
			if err != nil {
				return ingressPlan{}, fmt.Errorf("the state file's withdrawal for slot %d: %w", slot, err)
			}
			if s.sent != nil {
				*s.sent = stored
			}
			step("slot %d is already withdrawn in the mailbox (revision %d): no frame is sent again", slot, record.Revision)
			return ingressPlan{done: true}, nil
		}
		prev, err := declarationFromFile(record.Declaration)
		if err != nil {
			return ingressPlan{}, fmt.Errorf("the state file's declaration for slot %d: %w", slot, err)
		}
		d = withdrawalOf(prev, revision, chain.head)
		if s.pairWithdraw {
			d.Expiry = 1
		}
		gatewayHex = record.Gateway
	} else {
		d = gateway.IngressDeclaration{
			Label: s.label, Lease: s.lease, Port: s.port, Genesis: chain.genesis,
			Gateway: s.gateway, Revision: revision, Expiry: s.expiry,
		}
		gatewayHex = hex.EncodeToString(s.gateway[:])
	}
	signed := gateway.IngressDeclaration{}
	if s.reuse != nil {
		signed = *s.reuse
	} else {
		signed, err = gateway.Sign(ck, d)
		if err != nil {
			return ingressPlan{}, err
		}
	}
	if s.sent != nil {
		*s.sent = signed
	}
	step("2/7 slot %d chosen (revision %d); declaration signed with the composite key", slot, revision)
	notAfter := uint64(time.Now().Add(s.validFor).Unix())
	frame, put, err := buildIngressFrame(ingressBuild{
		Genesis: chain.genesis, Lease: s.lease, Slot: uint8(slot), Revision: revision,
		NotAfter: notAfter, Declaration: signed, Provider: chain.provider, Consumer: consumerKey,
	})
	if err != nil {
		return ingressPlan{}, err
	}
	step("3/7 declaration sealed to the provider's key; frame signed by the consumer; PUT signed")

	return ingressPlan{
		s: s, state: state, views: views, slot: slot, key: key, revision: revision, signed: signed,
		gatewayHex: gatewayHex, frame: frame, put: put, notAfter: notAfter, head: chain.head,
		hadRecord: hadRecord, record: record, hadPrev: hadPrevRecord, prevRecord: prevRecord,
	}, nil
}

// checkReusedDeclaration reports whether a saved renewal can be sent again: it is for this lease,
// this port, this expiry and this key, its expiry is still ahead of the head, its signature
// verifies, and its revision is above every revision held. Otherwise it wraps errStaleRenewal.
func checkReusedDeclaration(r gateway.IngressDeclaration, s ingressSend, genesis, account [32]byte, head, floor uint64) error {
	switch {
	case r.Label != s.label, r.Lease != s.lease, r.Port != s.port, r.Genesis != genesis,
		r.Account != account, r.Gateway != s.gateway, r.Expiry != s.expiry:
		return fmt.Errorf("%w: the lease, port, key, gateway or expiry differ", errStaleRenewal)
	case r.Expiry <= head:
		return fmt.Errorf("%w: its expiry %d is at or behind the head %d", errStaleRenewal, r.Expiry, head)
	case r.Revision <= floor:
		return fmt.Errorf("%w: revision %d is not above the held revision %d", errStaleRenewal, r.Revision, floor)
	}
	if err := gateway.VerifyDeclaration(r); err != nil {
		return fmt.Errorf("%w: %v", errStaleRenewal, err)
	}
	return nil
}

// commitIngressSend writes a planned declaration: the pending state, the PUT, and the settled state.
func commitIngressSend(ctx context.Context, p ingressPlan) error {
	step := func(format string, args ...any) { fmt.Printf("step: "+format+"\n", args...) }
	s, state, views, slot, key, revision, signed := p.s, p.state, p.views, p.slot, p.key, p.revision, p.signed
	gatewayHex, frame, put, notAfter := p.gatewayHex, p.frame, p.put, p.notAfter
	hadRecord, record, hadPrevRecord, prevRecord := p.hadRecord, p.record, p.hadPrev, p.prevRecord
	_, _, _, _ = hadRecord, record, hadPrevRecord, prevRecord
	// The state is written before the PUT, marked pending, so a PUT that times out can still be
	// settled later. Nothing is lost if the process stops between the two.
	state.Slots[key] = ingressSlotRecord{
		Gateway: gatewayHex, Revision: revision, NotAfter: notAfter, Withdrawn: s.withdraw,
		Pending: true, Declaration: ingressFileOf(signed),
	}
	// The saved renewal stays on disk until the mailbox accepts the frame.
	if cur, err := loadIngressState(s.statePath, s.lease); err == nil {
		state.Renewal = cur.Renewal
	}
	if err := saveIngressState(s.statePath, state); err != nil {
		return fmt.Errorf("the state file was not written, so nothing was sent: %w", err)
	}
	step("4/7 state file records slot %d as pending", slot)

	status, reply, err := putIngressSlot(ctx, &http.Client{Timeout: 15 * time.Second}, s.mailbox, s.lease, slot, frame, put)
	if err != nil {
		return fmt.Errorf("slot %d: the PUT did not finish (%v). The slot stays marked pending in the state file, because the mailbox may have stored the frame. Settle it with `tenantctl ingress withdraw --slot %d` or declare again", slot, err, slot)
	}
	if status >= 500 {
		// A server error, including one from a proxy in front of the mailbox, does not say that
		// nothing was stored. The record stays pending, as after a PUT that timed out.
		return fmt.Errorf("slot %d: the mailbox answered HTTP %d (%q), so it may have stored the frame. The slot stays marked pending in the state file. Settle it with `tenantctl ingress withdraw --slot %d`", slot, status, reply, slot)
	}
	if status < 200 || status >= 300 {
		// The mailbox said no, so nothing is stored: the previous record comes back.
		if hadPrevRecord {
			state.Slots[key] = prevRecord
		} else {
			delete(state.Slots, key)
		}
		if err := saveIngressState(s.statePath, state); err != nil {
			return fmt.Errorf("slot %d refused, and the state file was not restored: %w", slot, err)
		}
		step("5/7 mailbox refused the frame: HTTP %d, reply %q", status, reply)
		return fmt.Errorf("slot %d: %s (mailbox replied %q)", slot, explainIngressRefusal(status, reply), reply)
	}
	step("5/7 mailbox answered HTTP %d, reply %q", status, reply)

	rec := state.Slots[key]
	rec.Pending = false
	state.Slots[key] = rec
	state.Renewal = nil
	if err := saveIngressState(s.statePath, state); err != nil {
		return fmt.Errorf("the mailbox accepted slot %d, but the state file was not written: %w", slot, err)
	}
	step("6/7 state file: slot %d, gateway %s, revision %d, not pending", slot, gatewayHex, revision)
	if s.withdraw {
		fmt.Printf("slot %d: the withdrawal (revision %d, expiry at block %d) is stored in the mailbox. The route stops once the Agent reads it.\n", slot, revision, p.head)
	} else {
		fmt.Printf("slot %d: stored in the mailbox: gateway %s, port %d, revision %d, expiry block %d, frame valid until unix %d.\n",
			slot, gatewayHex, s.port, revision, s.expiry, notAfter)
		if views[slot].Held && !(hadRecord && record.Gateway == gatewayHex) {
			fmt.Printf("note: slot %d held a declaration for another gateway, which this one replaces.\n", slot)
		}
	}
	step("7/7 done")
	return nil
}

func runIngressSend(ctx context.Context, cf ingressChainFlags, s ingressSend) error {
	p, err := planIngressSend(ctx, cf, s)
	if err != nil || p.done {
		return err
	}
	return commitIngressSend(ctx, p)
}

// occupiedIngressSlot reports whether a slot holds a live declaration: one the mailbox holds, or
// one this tool recorded that has not ended. A mailbox that lost its memory does not free it.
func occupiedIngressSlot(n int, state ingressState, views []ingressSlotView, nowUnix uint64) bool {
	if views[n].Held {
		return true
	}
	r, ok := state.Slots[strconv.Itoa(n)]
	// A pending record counts as occupied: its frame may be in the mailbox until it is settled.
	return ok && (r.Pending || (!r.Withdrawn && r.NotAfter > nowUnix))
}

// chooseIngressSlot picks the slot for a publish or withdrawal.
func chooseIngressSlot(s ingressSend, state ingressState, views []ingressSlotView, nowUnix uint64) (int, error) {
	if s.slot >= 0 {
		if s.slot >= ingressSlotCount {
			return 0, fmt.Errorf("--slot must be 0 to %d", ingressSlotCount-1)
		}
		return s.slot, nil
	}
	if s.withdraw {
		if s.gateway != ([32]byte{}) {
			gw := hex.EncodeToString(s.gateway[:])
			for n := 0; n < ingressSlotCount; n++ {
				if r, ok := state.Slots[strconv.Itoa(n)]; ok && r.Gateway == gw && (!r.Withdrawn || r.Pending) {
					return n, nil
				}
			}
			// TP8: a withdrawal the mailbox took, which the gateway may have missed, is settled but
			// still names the gateway. Choosing it sends the stored withdrawal to the intake again.
			for n := 0; n < ingressSlotCount; n++ {
				if r, ok := state.Slots[strconv.Itoa(n)]; ok && r.Gateway == gw && r.Withdrawn && !r.Pending {
					return n, nil
				}
			}
			return 0, errors.New("no declaration of this tool for that gateway in this lease: nothing to withdraw")
		}
		return 0, errors.New("withdraw needs --slot or --gateway: the declaration to withdraw")
	}
	if s.gateway != ([32]byte{}) {
		gw := hex.EncodeToString(s.gateway[:])
		for n := 0; n < ingressSlotCount; n++ {
			if r, ok := state.Slots[strconv.Itoa(n)]; ok && r.Gateway == gw {
				return n, nil
			}
		}
	}
	for n := 0; n < ingressSlotCount; n++ {
		if !occupiedIngressSlot(n, state, views, nowUnix) {
			return n, nil
		}
	}
	return 0, errors.New("all four slots of this lease hold a live declaration: withdraw one with `tenantctl ingress withdraw --slot <n>`, or pick a slot with --slot to replace it")
}

func max64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

// ingressCommonFlags registers the flags the mailbox commands share.
func ingressCommonFlags(flags *flag.FlagSet) (wallet, chainRPC, mailbox, statePath *string, lease *uint64, validFor *time.Duration, trustRPC *bool, genesis *genesisOptions) {
	wallet = flags.String("wallet", "", "the tenant's wallet (the lease's consumer signs)")
	chainRPC = flags.String("chain", "", "the chain's JSON-RPC endpoint, or a comma-separated list")
	mailbox = flags.String("mailbox", "", "the provider's mailbox base URL, https or loopback http")
	statePath = flags.String("state", "", "the tenant's local record of this lease's slots (revisions and gateways; holds no key)")
	lease = flags.Uint64("lease", 0, "the lease id")
	validFor = flags.Duration("valid-for", ingressDefaultValidFor, "how long the frame runs from now (at most 24h, the mailbox's limit)")
	trustRPC = flags.Bool("trust-rpc", false, "accept a non-loopback --chain whose answers are not verified against finalized headers")
	genesis = genesisFlags(flags)
	return
}

// runIngressPublish signs a declaration for one gateway and PUTs it to one of the lease's slots.
func runIngressPublish(args []string) error {
	flags := flag.NewFlagSet("tenantctl ingress publish", flag.ContinueOnError)
	wallet, chainRPC, mailbox, statePath, lease, validFor, trustRPC, genesis := ingressCommonFlags(flags)
	gatewayHex := flags.String("gateway", "", "the gateway's account (64 hex)")
	label := flags.String("label", "", "the route label (lowercase, hyphens, no xn-- form)")
	port := flags.Uint("port", 0, "the container port the workload listens on")
	expiry := flags.Uint64("expiry", 0, "the expiry block; at most one day (28800 blocks) past the finalized head")
	slot := flags.Int("slot", -1, "the slot 0 to 3 (default: the gateway's slot, or the first free one)")
	revision := flags.Uint64("revision", 0, "the revision (default: above everything written for the slot)")
	intake := flags.String("intake", "", "the gateway's intake base URL, https or loopback http (e.g. http://127.0.0.1:8090)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *lease == 0 || *expiry == 0 || *mailbox == "" || *chainRPC == "" || *wallet == "" || *gatewayHex == "" || *intake == "" {
		return errors.New("usage: tenantctl ingress declare --wallet <seed> --chain <rpc> --mailbox <url> --intake <url> --lease <id> --state <file> --gateway <hex32> --label <name> --port <n> --expiry <block> [--slot n] [--revision n] [--valid-for 12h]")
	}
	g, err := ingressHex32(*gatewayHex)
	if err != nil {
		return fmt.Errorf("--gateway: %w", err)
	}
	if !gateway.ValidLabel(*label) {
		return errors.New("--label must be lowercase letters, digits and hyphens, with no xn-- form")
	}
	if *port == 0 || *port > 65535 {
		return errors.New("--port must be 1 to 65535: the container port")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var sent gateway.IngressDeclaration
	if err := runIngressSend(ctx, ingressChainFlags{wallet: wallet, chainRPC: chainRPC, trustRPC: trustRPC, genesis: genesis}, ingressSend{
		mailbox: *mailbox, statePath: *statePath, lease: *lease, slot: *slot, revision: *revision,
		validFor: *validFor, gateway: g, label: *label, port: uint16(*port), expiry: *expiry, sent: &sent,
	}); err != nil {
		return err
	}
	return sendToIntake(*intake, sent)
}

// sendToIntake posts the declaration the mailbox slot carries to the gateway's intake. It runs
// after the slot, so a failure here leaves the slot as it is and says so. Running the command
// again sends a new revision to both places, or, for a withdrawal, resends the stored one.
func sendToIntake(intake string, d gateway.IngressDeclaration) error {
	body, err := encodeIngressFile(d)
	if err != nil {
		return err
	}
	status, reply, err := postIngress(intake, body)
	if err != nil {
		return fmt.Errorf("the mailbox has the declaration, but the gateway intake was not reached (%v). Run the same command again: it sends the gateway its copy", err)
	}
	fmt.Printf("gateway intake answered %d: %s\n", status, meaningOf(status, reply))
	switch status {
	case http.StatusNoContent, http.StatusAccepted:
		return nil
	}
	return fmt.Errorf("the gateway intake did not accept the declaration (%d). The mailbox keeps its copy; run the same command again once the gateway is ready", status)
}

// runIngressUnpublish withdraws the declaration in one slot: a later revision whose expiry is
// the finalized head, so the Agent stops the route.
func runIngressUnpublish(args []string) error {
	flags := flag.NewFlagSet("tenantctl ingress unpublish", flag.ContinueOnError)
	wallet, chainRPC, mailbox, statePath, lease, validFor, trustRPC, genesis := ingressCommonFlags(flags)
	slot := flags.Int("slot", -1, "the slot to withdraw, 0 to 3")
	gatewayHex := flags.String("gateway", "", "instead of --slot: the gateway whose declaration to withdraw (found in --state)")
	revision := flags.Uint64("revision", 0, "the revision (default: above everything written for the slot)")
	intake := flags.String("intake", "", "the gateway's intake base URL, https or loopback http (e.g. http://127.0.0.1:8090)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *lease == 0 || *mailbox == "" || *chainRPC == "" || *wallet == "" || *intake == "" || (*slot < 0 && *gatewayHex == "") {
		return errors.New("usage: tenantctl ingress withdraw --wallet <seed> --chain <rpc> --mailbox <url> --intake <url> --lease <id> --state <file> (--slot <n> | --gateway <hex32>) [--valid-for 24h]")
	}
	var gw [32]byte
	if *gatewayHex != "" {
		var err error
		if gw, err = ingressHex32(*gatewayHex); err != nil {
			return fmt.Errorf("--gateway: %w", err)
		}
	}
	if !flagSet(flags, "valid-for") {
		*validFor = ingressMaxValidFor // a withdrawal stays as long as the route allows
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var sent gateway.IngressDeclaration
	if err := runIngressSend(ctx, ingressChainFlags{wallet: wallet, chainRPC: chainRPC, trustRPC: trustRPC, genesis: genesis}, ingressSend{
		mailbox: *mailbox, statePath: *statePath, lease: *lease, slot: *slot, revision: *revision,
		validFor: *validFor, withdraw: true, gateway: gw, sent: &sent,
	}); err != nil {
		return err
	}
	return sendToIntake(*intake, sent)
}

// flagSet reports whether a flag was given on the command line.
func flagSet(flags *flag.FlagSet, name string) bool {
	set := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// runIngressSlots shows what the mailbox holds in each slot, and which gateway this tool
// declared there. The gateway itself is sealed, so the mailbox cannot show it.
func runIngressSlots(args []string) error {
	flags := flag.NewFlagSet("tenantctl ingress slots", flag.ContinueOnError)
	mailbox := flags.String("mailbox", "", "the provider's mailbox base URL")
	lease := flags.Uint64("lease", 0, "the lease id")
	statePath := flags.String("state", "", "optional: the local record, to name the gateway of each slot")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *mailbox == "" || *lease == 0 {
		return errors.New("usage: tenantctl ingress slots --mailbox <url> --lease <id> [--state <file>]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	state := ingressState{Slots: map[string]ingressSlotRecord{}}
	if *statePath != "" {
		var err error
		if state, err = loadIngressState(*statePath, *lease); err != nil {
			return err
		}
	}
	now := uint64(time.Now().Unix())
	for n := 0; n < ingressSlotCount; n++ {
		v, err := getIngressSlot(ctx, &http.Client{Timeout: 15 * time.Second}, *mailbox, *lease, n)
		if err != nil {
			return err
		}
		known := "unknown (not written by this tool)"
		if r, ok := state.Slots[strconv.Itoa(n)]; ok {
			known = "gateway " + r.Gateway
			if r.Withdrawn {
				known += " (withdrawn)"
			}
		}
		if !v.Held {
			fmt.Printf("slot %d: empty; %s\n", n, known)
			continue
		}
		left := int64(v.NotAfter) - int64(now)
		fmt.Printf("slot %d: held, revision %d, frame valid until unix %d (%ds left); %s\n", n, v.Revision, v.NotAfter, left, known)
	}
	return nil
}

// runIngressShowCommand is `tenantctl ingress show`: a declaration file checked offline (--file,
// as before), or the lease's mailbox slots (--mailbox and --lease).
func runIngressShowCommand(args []string) error {
	for _, a := range args {
		if a == "--file" || strings.HasPrefix(a, "--file=") {
			return runIngressShow(args)
		}
	}
	return runIngressSlots(args)
}
