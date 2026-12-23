package blockchainbridge

// Tests for the validator-side governance client (ADR-049 Amendment 3):
// call encodings pinned against hand-built SCALE bytes, the proposal record
// decoder, drift guards against the runtime sources, and VerifyProvider against
// a stateful fake chain that models pallet-governance's rules (active-validator
// gate, two-thirds threshold, timelock, permissionless execute).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

// ---- encodings, byte for byte ---------------------------------------------

func govTestProvider(seed byte) [32]byte { return testBondProvider(seed) }

func TestGovernanceCallEncodingsArePinnedByteForByte(t *testing.T) {
	provider := govTestProvider(0x07)

	// ProviderRegistry (index 10).set_status (call_index 1): provider(32) ++ status.
	// Verified = 1.
	wantSetStatus := append([]byte{10, 1}, bytes.Repeat([]byte{0x07}, 32)...)
	wantSetStatus = append(wantSetStatus, 1)
	if got := EncodeVerifyProviderCall(provider); !bytes.Equal(got, wantSetStatus) {
		t.Fatalf("set_status(Verified):\n got  %x\n want %x", got, wantSetStatus)
	}

	// propose wraps the inner call with NO length prefix (Box<RuntimeCall>).
	wantPropose := append([]byte{21, 0}, wantSetStatus...)
	if got := encodeGovernanceProposeCall(EncodeVerifyProviderCall(provider)); !bytes.Equal(got, wantPropose) {
		t.Fatalf("propose:\n got  %x\n want %x", got, wantPropose)
	}
	if len(wantPropose) != 2+2+32+1 {
		t.Fatalf("propose is not the bare concatenation: %d bytes", len(wantPropose))
	}

	// vote: u32 little-endian id, then the SCALE bool.
	for _, tc := range []struct {
		id      uint32
		approve bool
		want    []byte
	}{
		{5, true, []byte{21, 1, 5, 0, 0, 0, 1}},
		{0x01020304, false, []byte{21, 1, 4, 3, 2, 1, 0}},
		{0, true, []byte{21, 1, 0, 0, 0, 0, 1}},
	} {
		if got := encodeGovernanceVoteCall(tc.id, tc.approve); !bytes.Equal(got, tc.want) {
			t.Fatalf("vote(%d,%t):\n got  %x\n want %x", tc.id, tc.approve, got, tc.want)
		}
	}

	// execute: u32 LE id, then Weight = Compact<u64> ref_time ++ Compact<u64> proof_size.
	//   compact(1)       = 0x04                       (single-byte mode)
	//   compact(262_144) = (262144<<2)|2 = 0x00100002 -> 02 00 10 00 (four-byte mode)
	//   compact(2e9)     = big-integer mode: prefix ((4-4)<<2)|3 = 0x03, then the 4 LE
	//                      bytes of 0x77359400 -> 00 94 35 77
	for _, tc := range []struct {
		id    uint32
		bound GovernanceWeight
		want  []byte
	}{
		{1, GovernanceWeight{RefTime: 1, ProofSize: 1}, []byte{21, 2, 1, 0, 0, 0, 0x04, 0x04}},
		{7, DefaultExecuteWeightBound, []byte{21, 2, 7, 0, 0, 0, 0x03, 0x00, 0x94, 0x35, 0x77, 0x02, 0x00, 0x10, 0x00}},
		{0x0a0b0c0d, GovernanceWeight{RefTime: 0, ProofSize: 63}, []byte{21, 2, 0x0d, 0x0c, 0x0b, 0x0a, 0x00, 0xfc}},
	} {
		if got := encodeGovernanceExecuteCall(tc.id, tc.bound); !bytes.Equal(got, tc.want) {
			t.Fatalf("execute(%d,%+v):\n got  %x\n want %x", tc.id, tc.bound, got, tc.want)
		}
	}
	if DefaultExecuteWeightBound != (GovernanceWeight{RefTime: 2_000_000_000, ProofSize: 262_144}) {
		t.Fatalf("DefaultExecuteWeightBound moved: %+v (update the pinned execute vector too)", DefaultExecuteWeightBound)
	}

	if got, want := encodeGovernanceExpireCall(9), []byte{21, 3, 9, 0, 0, 0}; !bytes.Equal(got, want) {
		t.Fatalf("expire: got %x want %x", got, want)
	}
}

func TestGovernanceStorageKeysHaveTheExpectedShape(t *testing.T) {
	if got := governanceNextProposalIDStorageKey(); len(got) != 2+64 {
		t.Fatalf("NextProposalId is a plain StorageValue key (32 bytes), got %s", got)
	}
	key := governanceProposalStorageKey(0x01020304)
	raw, err := decodeHex(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 32+16+4 {
		t.Fatalf("Proposals[id] is prefix(32) ++ blake2_128(16) ++ u32(4), got %d bytes", len(raw))
	}
	if !bytes.Equal(raw[48:], []byte{4, 3, 2, 1}) {
		t.Fatalf("Proposals key must end in the u32 little-endian id, got %x", raw[48:])
	}
	if !bytes.Equal(raw[:32], append(twox128([]byte("Governance")), twox128([]byte("Proposals"))...)) {
		t.Fatal("Proposals key does not start with twox128(Governance) ++ twox128(Proposals)")
	}
}

// TestGovernanceIndicesMatchTheRuntimeSources fails the build when the runtime
// renumbers pallet-governance or one of its calls (or ProviderRegistry.set_status)
// without this encoder following, instead of a live dispatch mis-routing.
func TestGovernanceIndicesMatchTheRuntimeSources(t *testing.T) {
	runtime, err := os.ReadFile("../../../blockchain/runtime/src/lib.rs")
	if err != nil {
		t.Fatalf("read the runtime source: %v", err)
	}
	for _, check := range []struct {
		name  string
		re    string
		index int
	}{
		{"Governance", `#\[runtime::pallet_index\((\d+)\)\]\s*pub type Governance\b`, governancePalletIndex},
		{"ProviderRegistry", `#\[runtime::pallet_index\((\d+)\)\]\s*pub type ProviderRegistry\b`, providerRegistryPalletIndex},
	} {
		match := regexp.MustCompile(check.re).FindSubmatch(runtime)
		if match == nil {
			t.Fatalf("could not find %s's pallet_index in blockchain/runtime/src/lib.rs", check.name)
		}
		if string(match[1]) != fmt.Sprint(check.index) {
			t.Fatalf("%s is pallet index %s in the runtime but %d here", check.name, match[1], check.index)
		}
	}

	for _, check := range []struct {
		path, fn string
		index    int
	}{
		{"../../../blockchain/pallets/governance/src/lib.rs", "propose", governanceProposeCallIndex},
		{"../../../blockchain/pallets/governance/src/lib.rs", "vote", governanceVoteCallIndex},
		{"../../../blockchain/pallets/governance/src/lib.rs", "execute", governanceExecuteCallIndex},
		{"../../../blockchain/pallets/governance/src/lib.rs", "expire", governanceExpireCallIndex},
		{"../../../blockchain/pallets/provider-registry/src/lib.rs", "set_status", setStatusCallIndex},
	} {
		source, err := os.ReadFile(check.path)
		if err != nil {
			t.Fatalf("read %s: %v", check.path, err)
		}
		re := regexp.MustCompile(`#\[pallet::call_index\((\d+)\)\]\s*#\[pallet::weight\([^\n]*\)\]\s*pub fn ` + check.fn + `\b`)
		match := re.FindSubmatch(source)
		if match == nil {
			t.Fatalf("could not find %s's call_index in %s", check.fn, check.path)
		}
		if string(match[1]) != fmt.Sprint(check.index) {
			t.Fatalf("%s is call_index %s in the pallet but %d here", check.fn, match[1], check.index)
		}
	}
}

// ---- proposal record decoding ---------------------------------------------

func govTestProposalBytes(proposer [32]byte, call []byte, createdAt uint32, approved bool, executableAt, expiresAt uint32, votes []GovernanceVote) []byte {
	out := append([]byte{}, proposer[:]...)
	out = append(out, compactUint(uint64(len(call)))...)
	out = append(out, call...)
	hash := blake2b.Sum256(call)
	out = append(out, hash[:]...)
	out = binary.LittleEndian.AppendUint32(out, createdAt)
	if approved {
		out = append(out, 1)
		out = binary.LittleEndian.AppendUint32(out, executableAt)
		out = binary.LittleEndian.AppendUint32(out, expiresAt)
	} else {
		out = append(out, 0)
	}
	out = append(out, compactUint(uint64(len(votes)))...)
	for _, vote := range votes {
		out = append(out, vote.Voter[:]...)
		if vote.Approve {
			out = append(out, 1)
		} else {
			out = append(out, 0)
		}
	}
	return out
}

func TestDecodeGovernanceProposal(t *testing.T) {
	proposer := govTestProvider(0xA1)
	call := EncodeVerifyProviderCall(govTestProvider(0x07))
	votes := []GovernanceVote{{Voter: govTestProvider(0xB1), Approve: true}, {Voter: govTestProvider(0xB2), Approve: false}}

	voting, err := decodeGovernanceProposal(govTestProposalBytes(proposer, call, 42, false, 0, 0, votes))
	if err != nil {
		t.Fatal(err)
	}
	if voting.Approved || voting.CreatedAt != 42 || voting.Proposer != proposer || !bytes.Equal(voting.Call, call) || len(voting.Votes) != 2 {
		t.Fatalf("voting proposal decoded wrongly: %+v", voting)
	}
	if !voting.HasVoted(govTestProvider(0xB2)) || voting.HasVoted(govTestProvider(0xB3)) || countApprovals(voting) != 1 {
		t.Fatalf("vote helpers wrong: %+v", voting)
	}

	approved, err := decodeGovernanceProposal(govTestProposalBytes(proposer, call, 42, true, 150, 250, votes))
	if err != nil {
		t.Fatal(err)
	}
	if !approved.Approved || approved.ExecutableAt != 150 || approved.ExpiresAt != 250 {
		t.Fatalf("approved proposal decoded wrongly: %+v", approved)
	}

	good := govTestProposalBytes(proposer, call, 42, true, 150, 250, votes)
	for name, bad := range map[string][]byte{
		"trailing byte": append(append([]byte{}, good...), 0),
		"truncated":     good[:len(good)-5],
		"empty":         nil,
		"bad status":    func() []byte { b := append([]byte{}, good...); b[32+1+len(call)+32+4] = 9; return b }(),
		"bad vote bool": func() []byte { b := append([]byte{}, good...); b[len(b)-1] = 7; return b }(),
	} {
		if _, err := decodeGovernanceProposal(bad); err == nil {
			t.Fatalf("%s: expected a decode error", name)
		}
	}
}

// ---- stateful fake chain ---------------------------------------------------

type govSubmission struct {
	Signer [32]byte
	Kind   string // propose | vote | execute | expire | sudo | other
	Height uint64
	ID     uint32
	Err    string // the dispatch error the pallet would have raised ("" = ok)
}

type govProposal struct {
	proposer     [32]byte
	call         []byte
	createdAt    uint32
	approved     bool
	executableAt uint32
	expiresAt    uint32
	votes        []GovernanceVote
}

// govTestChain models pallet-governance (and the slice of provider-registry and
// network-validator the flow reads). The finalized head advances by `tick`
// blocks on every chain_getFinalizedHead read, so time passes as the client
// polls; extrinsics take effect (and are "finalized") at once.
type govTestChain struct {
	onChainScheduling bool
	t                 *testing.T

	mu      sync.Mutex
	chain   string
	height  uint64
	tick    uint64
	active  [][32]byte
	members map[[32]byte]uint32 // Governance::Members
	// suspended holds the accounts whose validator record reads Suspended.
	suspended map[[32]byte]bool
	provider  map[[32]byte]byte

	nextID    uint32
	proposals map[uint32]*govProposal

	votingPeriod uint32
	execDelay    uint32
	execWindow   uint32

	// dropVotes: vote extrinsics are accepted by the pool but have no effect
	// (a closed voting period / a validator that never counts).
	dropVotes bool
	// growActiveOnPropose adds that many fresh active validators when a
	// proposal is created (raising the quorum denominator past the supplied keys).
	growActiveOnPropose int
	// failExecuteCall: the dispatched set_status fails (proposal consumed, status unchanged).
	failExecuteCall bool

	log []govSubmission
}

func newGovTestChain(t *testing.T, validators [][32]byte) *govTestChain {
	members := make(map[[32]byte]uint32, len(validators))
	for _, validator := range validators {
		members[validator] = 0
	}
	return &govTestChain{
		members: members, suspended: map[[32]byte]bool{},
		t: t, chain: "OpenInfra Development", height: 100, tick: 1,
		active: validators, provider: map[[32]byte]byte{},
		proposals:    map[uint32]*govProposal{},
		votingPeriod: 20, execDelay: 5, execWindow: 50,
	}
}

func (c *govTestChain) setProvider(p [32]byte, status byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.provider[p] = status
}

func (c *govTestChain) status(p [32]byte) (byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.provider[p]
	return s, ok
}

func (c *govTestChain) submissions(kind string) []govSubmission {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []govSubmission
	for _, s := range c.log {
		if kind == "" || s.Kind == kind {
			out = append(out, s)
		}
	}
	return out
}

func (c *govTestChain) isActive(a [32]byte) bool {
	for _, v := range c.active {
		if v == a {
			return true
		}
	}
	return false
}

// electorateSize is the threshold's denominator on proposal id.
func (c *govTestChain) electorateSize(id uint32) int {
	size := len(c.electorate(id))
	if size >= governanceMinActiveValidators {
		return size
	}
	for account, first := range c.members {
		if c.suspended[account] && first <= id {
			size++
		}
	}
	return size
}

// suspend takes account out of the active set, as the pallet does.
func (c *govTestChain) suspend(account [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = slices.DeleteFunc(slices.Clone(c.active), func(a [32]byte) bool { return a == account })
	c.suspended[account] = true
}

// electorate is the active validators admitted before proposal id.
func (c *govTestChain) electorate(id uint32) map[[32]byte]bool {
	out := map[[32]byte]bool{}
	for _, v := range c.active {
		if first, ok := c.members[v]; ok && first <= id {
			out[v] = true
		}
	}
	return out
}

func (c *govTestChain) hashAt(height uint64) string {
	var h [32]byte
	binary.BigEndian.PutUint64(h[24:], height)
	return "0x" + hex.EncodeToString(h[:])
}

func (c *govTestChain) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			c.t.Errorf("read request body: %v", err)
			return
		}
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			c.t.Errorf("decode request body: %v", err)
			return
		}
		result, err := c.dispatch(req.Method, req.Params)
		if err != nil {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":%q}}`, req.ID, err.Error())
			return
		}
		encoded, _ := json.Marshal(result)
		w.Header().Set("content-type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, encoded)
	}
}

func (c *govTestChain) dispatch(method string, params []json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch method {
	case "system_chain":
		return c.chain, nil
	case "state_getRuntimeVersion":
		return map[string]any{"specVersion": supportedSpecVersion, "transactionVersion": supportedTransactionVersion}, nil
	case "chain_getBlockHash":
		return c.hashAt(0), nil
	case "chain_getFinalizedHead":
		c.height += c.tick
		return c.hashAt(c.height), nil
	case "chain_getHeader":
		var hash string
		if err := json.Unmarshal(params[0], &hash); err != nil {
			return nil, err
		}
		raw, err := decodeHex(hash)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("bad block hash %q", hash)
		}
		return map[string]any{
			"parentHash":     c.hashAt(0),
			"number":         fmt.Sprintf("0x%x", binary.BigEndian.Uint64(raw[24:])),
			"stateRoot":      c.hashAt(0),
			"extrinsicsRoot": c.hashAt(0),
		}, nil
	case "state_getKeysPaged":
		var keys []string
		for account := range c.members {
			keys = append(keys, governanceMemberStorageKey(account))
		}
		return keys, nil
	case "state_getStorage":
		var key string
		if err := json.Unmarshal(params[0], &key); err != nil {
			return nil, err
		}
		return c.storage(key)
	case "system_accountNextIndex":
		// The fake applies each extrinsic at once and keeps no nonce, so nothing
		// is ever pending: the pool's next index is the finalized one, 0.
		return uint64(0), nil
	case "author_submitExtrinsic":
		var encoded string
		if err := json.Unmarshal(params[0], &encoded); err != nil {
			return nil, err
		}
		raw, err := decodeHex(encoded)
		if err != nil {
			return nil, err
		}
		c.apply(raw)
		hash := blake2b.Sum256(raw)
		return "0x" + hex.EncodeToString(hash[:]), nil
	default:
		return nil, fmt.Errorf("unexpected RPC method %q", method)
	}
}

func (c *govTestChain) storage(key string) (any, error) {
	raw, err := decodeHex(key)
	if err != nil {
		return nil, err
	}
	pfx := func(pallet, item string) []byte {
		return append(twox128([]byte(pallet)), twox128([]byte(item))...)
	}
	switch {
	case bytes.Equal(raw, pfx("Scheduling", "OnChainSchedulingEnabled")):
		if c.onChainScheduling {
			return "0x01", nil
		}
		return nil, nil
	case bytes.Equal(raw, pfx("Governance", "NextProposalId")):
		return "0x" + hex.EncodeToString(binary.LittleEndian.AppendUint32(nil, c.nextID)), nil
	case bytes.Equal(raw, pfx("NetworkValidator", "ActiveValidatorSet")):
		out := compactUint(uint64(len(c.active)))
		for _, v := range c.active {
			out = append(out, v[:]...)
		}
		return "0x" + hex.EncodeToString(out), nil
	case len(raw) == 80 && bytes.Equal(raw[:32], pfx("NetworkValidator", "Validators")):
		var account [32]byte
		copy(account[:], raw[48:])
		if !c.suspended[account] {
			return nil, nil
		}
		return "0x" + hex.EncodeToString(encodeValidatorRecordForTest(1, 0, 1000, 42)), nil
	case len(raw) == 80 && bytes.Equal(raw[:32], pfx("Governance", "Members")):
		var account [32]byte
		copy(account[:], raw[48:])
		first, ok := c.members[account]
		if !ok {
			return nil, nil
		}
		return "0x" + hex.EncodeToString(binary.LittleEndian.AppendUint32(nil, first)), nil
	case len(raw) == 52 && bytes.Equal(raw[:32], pfx("Governance", "Proposals")):
		p, ok := c.proposals[binary.LittleEndian.Uint32(raw[48:])]
		if !ok {
			return nil, nil
		}
		return "0x" + hex.EncodeToString(govTestProposalBytes(p.proposer, p.call, p.createdAt, p.approved, p.executableAt, p.expiresAt, p.votes)), nil
	case len(raw) == 80 && bytes.Equal(raw[:32], pfx("ProviderRegistry", "Providers")):
		var account [32]byte
		copy(account[:], raw[48:])
		status, ok := c.provider[account]
		if !ok {
			return nil, nil
		}
		record := make([]byte, 65)
		copy(record[:32], account[:])
		copy(record[32:64], account[:])
		record[64] = status
		return "0x" + hex.EncodeToString(record), nil
	default:
		return nil, nil // System::Account (nonce) and anything else: absent
	}
}

// apply decodes a signed extrinsic and applies pallet-governance's rules.
func (c *govTestChain) apply(raw []byte) {
	_, lenOffset, err := decodeCompactUint(raw)
	if err != nil {
		c.t.Errorf("extrinsic length: %v", err)
		return
	}
	body := raw[lenOffset:]
	const fixedPrefix = 1 + 1 + 32 + 1 + 64
	var signer [32]byte
	copy(signer[:], body[2:34])
	extra := body[fixedPrefix:]
	_, nonceLen, _ := decodeCompactUint(extra[2:])
	_, tipLen, _ := decodeCompactUint(extra[2+nonceLen:])
	call := body[fixedPrefix+2+nonceLen+tipLen:]

	record := govSubmission{Signer: signer, Height: c.height}
	switch {
	case len(call) >= 2 && call[0] == sudoPalletIndex && call[1] == sudoCallIndex:
		record.Kind = "sudo"
	case len(call) >= 2 && call[0] == governancePalletIndex:
		record.Err = c.applyGovernance(&record, signer, call)
	default:
		record.Kind = "other"
	}
	c.log = append(c.log, record)
}

func (c *govTestChain) applyGovernance(record *govSubmission, signer [32]byte, call []byte) string {
	switch call[1] {
	case governanceProposeCallIndex:
		record.Kind = "propose"
		if !c.isActive(signer) {
			return "NotActiveValidator"
		}
		if !c.electorate(c.nextID)[signer] {
			return "NotAdmitted"
		}
		id := c.nextID
		c.nextID++
		c.proposals[id] = &govProposal{proposer: signer, call: bytes.Clone(call[2:]), createdAt: uint32(c.height)}
		record.ID = id
		for i := 0; i < c.growActiveOnPropose; i++ {
			var fresh [32]byte
			rand.Read(fresh[:])
			c.active = append(c.active, fresh)
			// Admitted in time to count against this proposal.
			c.members[fresh] = id
		}
		return ""
	case governanceVoteCallIndex:
		record.Kind = "vote"
		id := binary.LittleEndian.Uint32(call[2:6])
		approve := call[6] == 1
		record.ID = id
		p, ok := c.proposals[id]
		switch {
		case c.dropVotes:
			return "VotingClosed"
		case !ok:
			return "UnknownProposal"
		case !c.isActive(signer):
			return "NotActiveValidator"
		case !c.electorate(id)[signer]:
			return "NotAdmitted"
		case p.approved:
			return "NotVoting"
		case uint32(c.height) >= p.createdAt+c.votingPeriod:
			return "VotingClosed"
		}
		for _, v := range p.votes {
			if v.Voter == signer {
				return "AlreadyVoted"
			}
		}
		p.votes = append(p.votes, GovernanceVote{Voter: signer, Approve: approve})
		electorate := c.electorate(id)
		approvals := 0
		for _, v := range p.votes {
			if v.Approve && electorate[v.Voter] {
				approvals++
			}
		}
		if approve && approvals > 0 && approvals*3 >= 2*c.electorateSize(id) {
			p.approved = true
			p.executableAt = uint32(c.height) + c.execDelay
			p.expiresAt = p.executableAt + c.execWindow
		}
		return ""
	case governanceExecuteCallIndex:
		record.Kind = "execute"
		id := binary.LittleEndian.Uint32(call[2:6])
		record.ID = id
		p, ok := c.proposals[id]
		switch {
		case !ok:
			return "UnknownProposal"
		case !p.approved:
			return "NotApproved"
		case uint32(c.height) < p.executableAt:
			return "TimelockActive"
		case uint32(c.height) >= p.expiresAt:
			return "ExecutionWindowClosed"
		}
		delete(c.proposals, id)
		inner := p.call
		if len(inner) == 3 && inner[0] == schedulingPalletIndex && inner[1] == setOnChainSchedulingCallIndex && !c.failExecuteCall {
			c.onChainScheduling = inner[2] == 1
		}
		if len(inner) == 2+32+1 && inner[0] == providerRegistryPalletIndex && inner[1] == setStatusCallIndex && !c.failExecuteCall {
			var target [32]byte
			copy(target[:], inner[2:34])
			if cur, ok := c.provider[target]; ok && cur == statusRegistered && inner[34] == statusVerified {
				c.provider[target] = statusVerified
			}
		}
		return ""
	case governanceExpireCallIndex:
		record.Kind = "expire"
		id := binary.LittleEndian.Uint32(call[2:6])
		record.ID = id
		p, ok := c.proposals[id]
		if !ok {
			return "UnknownProposal"
		}
		deadline := p.createdAt + c.votingPeriod
		if p.approved {
			deadline = p.expiresAt
		}
		if uint32(c.height) < deadline {
			return "NotExpired"
		}
		delete(c.proposals, id)
		return ""
	}
	record.Kind = "other"
	return ""
}

// ---- helpers ---------------------------------------------------------------

type govTestKey struct {
	path    string
	account [32]byte
}

func govWriteValidatorKey(t *testing.T, dir, name string) govTestKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+"-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	var account [32]byte
	copy(account[:], public)
	return govTestKey{path: path, account: account}
}

type govFixture struct {
	chain   *govTestChain
	rpc     *RPCClient
	keys    []govTestKey
	signers []*Registrar
	opts    VerifyProviderOptions
}

func newGovFixture(t *testing.T, validators int) *govFixture {
	t.Helper()
	dir := t.TempDir()
	keys := make([]govTestKey, validators)
	accounts := make([][32]byte, validators)
	for i := range keys {
		keys[i] = govWriteValidatorKey(t, dir, fmt.Sprintf("validator-%d", i))
		accounts[i] = keys[i].account
	}
	chain := newGovTestChain(t, accounts)
	server := httptest.NewServer(chain.handler())
	t.Cleanup(server.Close)
	rpc, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, len(keys))
	for i := range keys {
		paths[i] = keys[i].path
	}
	signers, err := ParseValidatorSigners(rpc, paths)
	if err != nil {
		t.Fatal(err)
	}
	provider := govTestProvider(0x07)
	chain.setProvider(provider, statusRegistered)
	return &govFixture{
		chain: chain, rpc: rpc, keys: keys, signers: signers,
		opts: VerifyProviderOptions{
			Provider: provider, Validators: signers,
			PollInterval: time.Millisecond, StepTimeout: 150 * time.Millisecond,
			MaxSubmitAttempts: 2, RetryDelay: time.Millisecond, MaxTimelockWait: 5 * time.Minute,
		},
	}
}

func (f *govFixture) run(t *testing.T) (VerifyProviderResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return VerifyProvider(ctx, f.rpc, f.opts)
}

// ---- VerifyProvider flows --------------------------------------------------

func TestVerifyProviderHappyPath(t *testing.T) {
	f := newGovFixture(t, 3)
	var progress []string
	f.opts.Progress = func(format string, args ...any) { progress = append(progress, fmt.Sprintf(format, args...)) }

	result, err := f.run(t)
	if err != nil {
		t.Fatalf("VerifyProvider: %v\nprogress: %s", err, strings.Join(progress, "\n"))
	}
	if result.Outcome != VerifyOutcomeVerified || result.Status != statusVerified {
		t.Fatalf("unexpected result: %+v", result)
	}
	if status, _ := f.chain.status(f.opts.Provider); status != statusVerified {
		t.Fatalf("provider status on chain = %d, want Verified", status)
	}

	// Exactly: propose by the FIRST validator, votes until approved (2 of 3),
	// one execute. Every extrinsic is a governance call signed by a validator
	// key; none is sudo-wrapped and none was signed by anything else.
	if sudo := f.chain.submissions("sudo"); len(sudo) != 0 {
		t.Fatalf("a sudo extrinsic was submitted: %+v", sudo)
	}
	if other := f.chain.submissions("other"); len(other) != 0 {
		t.Fatalf("a non-governance extrinsic was submitted: %+v", other)
	}
	proposes := f.chain.submissions("propose")
	if len(proposes) != 1 || proposes[0].Signer != f.keys[0].account || proposes[0].Err != "" {
		t.Fatalf("expected one clean propose by validator 0, got %+v", proposes)
	}
	votes := f.chain.submissions("vote")
	if len(votes) != 2 {
		t.Fatalf("expected 2 votes (2/3 of 3 validators), got %+v", votes)
	}
	for i, vote := range votes {
		if vote.Signer != f.keys[i].account || vote.Err != "" {
			t.Fatalf("vote %d: %+v", i, vote)
		}
	}
	executes := f.chain.submissions("execute")
	if len(executes) != 1 || executes[0].Err != "" {
		t.Fatalf("expected exactly one clean execute, got %+v", executes)
	}
	// The timelock was waited out by polling the finalized head, not by luck.
	var approvedAt uint64 = votes[1].Height
	if executes[0].Height < approvedAt+uint64(f.chain.execDelay) {
		t.Fatalf("execute at height %d is before the timelock (approved at %d, delay %d)", executes[0].Height, approvedAt, f.chain.execDelay)
	}
	if result.ProposalID != proposes[0].ID {
		t.Fatalf("result proposal id %d, proposed %d", result.ProposalID, proposes[0].ID)
	}
}

func TestVerifyProviderNoOpWhenAlreadyVerifiedOrActive(t *testing.T) {
	for name, tc := range map[string]struct {
		status  byte
		outcome VerifyOutcome
	}{
		"verified": {statusVerified, VerifyOutcomeAlreadyVerified},
		"active":   {statusActive, VerifyOutcomeAlreadyActive},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGovFixture(t, 3)
			f.chain.setProvider(f.opts.Provider, tc.status)
			result, err := f.run(t)
			if err != nil {
				t.Fatal(err)
			}
			if result.Outcome != tc.outcome || result.Status != tc.status {
				t.Fatalf("unexpected result %+v", result)
			}
			if got := f.chain.submissions(""); len(got) != 0 {
				t.Fatalf("a no-op must submit nothing, got %+v", got)
			}
		})
	}
}

func TestVerifyProviderRefusesOtherStatuses(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.setProvider(f.opts.Provider, 3) // Suspended
	if _, err := f.run(t); !errors.Is(err, ErrProviderNotVerifiable) {
		t.Fatalf("suspended: want ErrProviderNotVerifiable, got %v", err)
	}
	g := newGovFixture(t, 3)
	delete(g.chain.provider, g.opts.Provider)
	if _, err := g.run(t); !errors.Is(err, ErrProviderNotVerifiable) {
		t.Fatalf("unregistered: want ErrProviderNotVerifiable, got %v", err)
	}
	if got := append(f.chain.submissions(""), g.chain.submissions("")...); len(got) != 0 {
		t.Fatalf("nothing may be submitted, got %+v", got)
	}
}

func TestVerifyProviderRefusesANonDevChainBeforeSigningAnything(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.chain = "Polkadot"
	_, err := f.run(t)
	if !errors.Is(err, ErrNotDevChain) || !strings.Contains(err.Error(), "Polkadot") {
		t.Fatalf("want ErrNotDevChain naming the chain, got %v", err)
	}
	if got := f.chain.submissions(""); len(got) != 0 {
		t.Fatalf("a refused chain must see no submission, got %+v", got)
	}
	for _, dev := range []string{"OpenInfra Development", "OpenInfra Local Testnet"} {
		g := newGovFixture(t, 3)
		g.chain.chain = dev
		if _, err := g.run(t); err != nil {
			t.Fatalf("dev chain %q must pass the guard: %v", dev, err)
		}
	}
}

func TestVerifyProviderFailsEarlyOnABadValidatorSet(t *testing.T) {
	t.Run("fewer than 3 active validators: governance is inert", func(t *testing.T) {
		f := newGovFixture(t, 2)
		_, err := f.run(t)
		if err == nil || !strings.Contains(err.Error(), "inert") {
			t.Fatalf("want an inert-governance error, got %v", err)
		}
		if got := f.chain.submissions(""); len(got) != 0 {
			t.Fatalf("nothing may be submitted, got %+v", got)
		}
	})
	t.Run("a signer that is not an active validator", func(t *testing.T) {
		f := newGovFixture(t, 3)
		stranger := govWriteValidatorKey(t, t.TempDir(), "stranger")
		extra, err := NewRegistrarFromPKCS8File(f.rpc, stranger.path)
		if err != nil {
			t.Fatal(err)
		}
		f.opts.Validators = append([]*Registrar{extra}, f.signers...)
		if _, err := f.run(t); err == nil || !strings.Contains(err.Error(), "not in the ActiveValidatorSet") {
			t.Fatalf("want a not-active error, got %v", err)
		}
		if got := f.chain.submissions(""); len(got) != 0 {
			t.Fatalf("nothing may be submitted, got %+v", got)
		}
	})
	t.Run("a signer that is not admitted to governance", func(t *testing.T) {
		f := newGovFixture(t, 4)
		delete(f.chain.members, f.keys[0].account)
		if _, err := f.run(t); err == nil || !strings.Contains(err.Error(), "not admitted to governance") {
			t.Fatalf("want a not-admitted error, got %v", err)
		}
		if got := f.chain.submissions(""); len(got) != 0 {
			t.Fatalf("nothing may be submitted, got %+v", got)
		}
	})
	t.Run("too few admitted validators: governance is inert", func(t *testing.T) {
		f := newGovFixture(t, 3)
		delete(f.chain.members, f.keys[2].account)
		f.opts.Validators = f.signers[:2]
		if _, err := f.run(t); err == nil || !strings.Contains(err.Error(), "inert") {
			t.Fatalf("want an inert-governance error, got %v", err)
		}
		if got := f.chain.submissions(""); len(got) != 0 {
			t.Fatalf("nothing may be submitted, got %+v", got)
		}
	})
	t.Run("too few keys to reach two thirds", func(t *testing.T) {
		f := newGovFixture(t, 3)
		f.opts.Validators = f.signers[:1]
		if _, err := f.run(t); err == nil || !strings.Contains(err.Error(), "supply at least 2 keys") {
			t.Fatalf("want a not-enough-keys error, got %v", err)
		}
		if got := f.chain.submissions(""); len(got) != 0 {
			t.Fatalf("nothing may be submitted, got %+v", got)
		}
	})
	t.Run("the same key twice", func(t *testing.T) {
		f := newGovFixture(t, 3)
		f.opts.Validators = []*Registrar{f.signers[0], f.signers[0]}
		if _, err := f.run(t); err == nil || !strings.Contains(err.Error(), "twice") {
			t.Fatalf("want a duplicate-key error, got %v", err)
		}
	})
}

func TestVerifyProviderIsIdempotentAndResumesALiveProposal(t *testing.T) {
	f := newGovFixture(t, 3)
	// A previous run proposed and got one vote in, then died.
	call := EncodeVerifyProviderCall(f.opts.Provider)
	f.chain.proposals[0] = &govProposal{
		proposer: f.keys[0].account, call: call, createdAt: uint32(f.chain.height),
		votes: []GovernanceVote{{Voter: f.keys[0].account, Approve: true}},
	}
	f.chain.nextID = 1

	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if result.ProposalID != 0 {
		t.Fatalf("expected the live proposal 0 to be resumed, got %d", result.ProposalID)
	}
	if got := f.chain.submissions("propose"); len(got) != 0 {
		t.Fatalf("a second proposal was submitted instead of resuming: %+v", got)
	}
	votes := f.chain.submissions("vote")
	if len(votes) != 1 || votes[0].Signer != f.keys[1].account {
		t.Fatalf("only the missing vote (validator 1) is expected, got %+v", votes)
	}
	// And a rerun now is the already-Verified no-op.
	again, err := f.run(t)
	if err != nil || again.Outcome != VerifyOutcomeAlreadyVerified {
		t.Fatalf("rerun: %+v, %v", again, err)
	}
}

func TestVerifyProviderWorksWithOneOfThreeSuspended(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.suspend(f.keys[2].account)
	f.opts.Validators = f.signers[:2]
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != VerifyOutcomeVerified {
		t.Fatalf("unexpected result: %+v", result)
	}
	if votes := f.chain.submissions("vote"); len(votes) != 2 {
		t.Fatalf("both active validators must vote, got %+v", votes)
	}
}

func TestVerifyProviderReportsAHaltWithTwoOfThreeSuspended(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.suspend(f.keys[1].account)
	f.chain.suspend(f.keys[2].account)
	f.opts.Validators = f.signers[:1]
	if _, err := f.run(t); err == nil || !strings.Contains(err.Error(), "halted") {
		t.Fatalf("want a halted-governance error, got %v", err)
	}
	if got := f.chain.submissions(""); len(got) != 0 {
		t.Fatalf("nothing may be submitted, got %+v", got)
	}
}

func TestVerifyProviderCountsAdmittedValidatorsOnly(t *testing.T) {
	// Six active validators of which three are admitted: two approvals carry.
	f := newGovFixture(t, 6)
	for _, key := range f.keys[3:] {
		delete(f.chain.members, key.account)
	}
	f.opts.Validators = f.signers[:2]
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != VerifyOutcomeVerified {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestVerifyProviderSkipsAVoterAdmittedAfterAResumedProposal(t *testing.T) {
	f := newGovFixture(t, 4)
	call := EncodeVerifyProviderCall(f.opts.Provider)
	f.chain.proposals[0] = &govProposal{proposer: f.keys[1].account, call: call, createdAt: uint32(f.chain.height)}
	f.chain.nextID = 1
	f.chain.members[f.keys[0].account] = 1
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if result.ProposalID != 0 {
		t.Fatalf("expected proposal 0 to be resumed, got %d", result.ProposalID)
	}
	votes := f.chain.submissions("vote")
	if len(votes) != 2 || votes[0].Signer != f.keys[1].account || votes[1].Signer != f.keys[2].account {
		t.Fatalf("only the validators admitted before the proposal vote, got %+v", votes)
	}
}

func TestVerifyProviderSkipsAProposalForAnotherCall(t *testing.T) {
	f := newGovFixture(t, 3)
	other := EncodeVerifyProviderCall(govTestProvider(0x09))
	f.chain.proposals[0] = &govProposal{proposer: f.keys[0].account, call: other, createdAt: uint32(f.chain.height)}
	f.chain.nextID = 1
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if result.ProposalID != 1 || len(f.chain.submissions("propose")) != 1 {
		t.Fatalf("a proposal for a different provider must not be resumed: %+v", result)
	}
}

func TestVerifyProviderWaitsOutTheTimelockBeforeExecuting(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.execDelay = 40
	f.chain.execWindow = 400
	f.chain.votingPeriod = 100
	if _, err := f.run(t); err != nil {
		t.Fatal(err)
	}
	executes := f.chain.submissions("execute")
	if len(executes) != 1 || executes[0].Err != "" {
		t.Fatalf("a single execute that the pallet accepted (no TimelockActive), got %+v", executes)
	}
	votes := f.chain.submissions("vote")
	if executes[0].Height < votes[len(votes)-1].Height+40 {
		t.Fatalf("executed at %d before the 40-block timelock after the approving vote at %d", executes[0].Height, votes[len(votes)-1].Height)
	}
}

func TestVerifyProviderFailsFastOnAProductionLengthTimelock(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.execDelay = 28_800 // the default runtime: ~1 day
	f.chain.execWindow = 28_800
	f.chain.votingPeriod = 3_600
	f.opts.MaxTimelockWait = time.Minute
	_, err := f.run(t)
	if err == nil || !strings.Contains(err.Error(), "fast-governance") {
		t.Fatalf("want a fast-governance hint, got %v", err)
	}
	if got := f.chain.submissions("execute"); len(got) != 0 {
		t.Fatalf("execute must not be submitted inside the timelock: %+v", got)
	}
}

func TestVerifyProviderBoundedFailureWhenVotesNeverLand(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.dropVotes = true
	start := time.Now()
	_, err := f.run(t)
	if err == nil {
		t.Fatal("expected a bounded failure")
	}
	if !strings.Contains(err.Error(), "failed after 2 submission attempts") {
		t.Fatalf("unexpected error: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("the failure was not bounded: %s", time.Since(start))
	}
	if got := f.chain.submissions("execute"); len(got) != 0 {
		t.Fatalf("an unapproved proposal must never be executed: %+v", got)
	}
	if status, _ := f.chain.status(f.opts.Provider); status != statusRegistered {
		t.Fatalf("the provider must stay Registered, got %d", status)
	}
	// A best-effort expire was submitted so a rerun can propose afresh.
	if got := f.chain.submissions("expire"); len(got) != 1 {
		t.Fatalf("expected one best-effort expire, got %+v", got)
	}
}

func TestVerifyProviderReportsAProposalThatNeverReachesTwoThirds(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.growActiveOnPropose = 3 // 6 active after the proposal: 4 approvals needed, 3 keys supplied
	_, err := f.run(t)
	if !errors.Is(err, ErrProposalNotApproved) {
		t.Fatalf("want ErrProposalNotApproved, got %v", err)
	}
	if got := f.chain.submissions("execute"); len(got) != 0 {
		t.Fatalf("an unapproved proposal must never be executed: %+v", got)
	}
}

func TestVerifyProviderDoesNotClaimSuccessWhenTheExecutedCallFailed(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.failExecuteCall = true
	_, err := f.run(t)
	if err == nil || !strings.Contains(err.Error(), "still reads status 0") {
		t.Fatalf("an executed proposal whose call failed must be an error naming the read-back status, got %v", err)
	}
}

func TestVerifyProviderHonoursAContextDeadline(t *testing.T) {
	f := newGovFixture(t, 3)
	f.chain.dropVotes = true
	f.opts.StepTimeout = time.Hour
	f.opts.MaxSubmitAttempts = 5
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := VerifyProvider(ctx, f.rpc, f.opts)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("the context deadline must bound the run: err=%v after %s", err, time.Since(start))
	}
}

func TestOnChainSchedulingIsFlippedThroughGovernance(t *testing.T) {
	f := newGovFixture(t, 3)
	run := GovernanceRun{Validators: f.signers, MaxTimelockWait: 5 * time.Minute}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	already, state, err := EnsureOnChainScheduling(ctx, f.rpc, true, run)
	if err != nil || already || !state.Enabled {
		t.Fatalf("enable = (already %t, %+v, %v), want the flag flipped", already, state, err)
	}
	if n := len(f.chain.submissions("sudo")); n != 0 {
		t.Fatalf("%d sudo submissions, want none", n)
	}
	for kind, want := range map[string]int{"propose": 1, "vote": 2, "execute": 1} {
		if got := len(f.chain.submissions(kind)); got != want {
			t.Fatalf("%d %s submissions, want %d", got, kind, want)
		}
	}

	// A rerun submits nothing.
	before := len(f.chain.submissions(""))
	already, _, err = EnsureOnChainScheduling(ctx, f.rpc, true, run)
	if err != nil || !already || len(f.chain.submissions("")) != before {
		t.Fatalf("rerun = (already %t, %v), want a no-op", already, err)
	}
}
