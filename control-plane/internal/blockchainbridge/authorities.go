package blockchainbridge

// pallet-authorities (ADR-085): who runs each chain authority, how its two keys
// are replaced, and what a double finality vote costs.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	authoritiesPalletIndex = 28

	adoptAuthoritiesCallIndex     = 0
	admitAuthorityCallIndex       = 1
	removeAuthorityCallIndex      = 2
	setAuthorityOperatorCallIndex = 3
	replaceAuthorityKeysCallIndex = 4
	reportDoubleVoteCallIndex     = 5

	authorityPlaceSize = 3*32 + 4
	// doubleVoteSize is an encoded EquivocationProof: the list's number, the kind
	// of vote, the round, the voter, then twice a block hash, its number and a
	// signature.
	doubleVoteSize = 8 + 1 + 8 + 32 + 2*(32+4+64)
	// maxAuthorities is the runtime's MaxAuthorities.
	maxAuthorities = 16
)

// authorityKeyDomain starts what both new keys of an authority sign.
const authorityKeyDomain = "openinfra/authority-key/v1"

// authoritiesErrorNames are pallet_authorities::Error's variants in source order.
var authoritiesErrorNames = []string{
	"NotAdopted", "NotThePresentKeys", "ChangeWaiting", "NotAnOperator",
	"AlreadyAnOperator", "OperatorNotAllowed", "TooManyPlaces", "TooFewPlaces",
	"KeyNotFresh", "BadKeyProof", "TooSoon", "UnknownVoter", "AlreadyReported",
	"BadVoteProof",
}

// AuthorityPlace is one authority: its operator, the key that signs blocks and
// the key that votes on finality.
type AuthorityPlace struct {
	Operator, Aura, Grandpa [32]byte
	// KeysSince is the block that last set the keys, zero if none did.
	KeysSince uint32
}

// AuthorityKeys are the keys a node made for an operator, with each key's
// signature over the request.
type AuthorityKeys struct {
	Aura, Grandpa           [32]byte
	AuraProof, GrandpaProof [64]byte
}

// Bytes is the form the commands pass around: both keys, then both signatures.
func (k AuthorityKeys) Bytes() []byte {
	return slices.Concat(k.Aura[:], k.Grandpa[:], k.AuraProof[:], k.GrandpaProof[:])
}

// ParseAuthorityKeys reads what Bytes wrote.
func ParseAuthorityKeys(value []byte) (AuthorityKeys, error) {
	var keys AuthorityKeys
	if len(value) != len(keys.Bytes()) {
		return keys, fmt.Errorf("an authority's keys and proofs are %d bytes, got %d", len(keys.Bytes()), len(value))
	}
	copy(keys.Aura[:], value)
	copy(keys.Grandpa[:], value[32:])
	copy(keys.AuraProof[:], value[64:])
	copy(keys.GrandpaProof[:], value[128:])
	return keys, nil
}

// CheckAuthorityKeys checks, before a call that waits a day is proposed, that
// the keys were made for this operator on this chain. It reads the voting key's
// signature only; the chain checks both.
func CheckAuthorityKeys(keys AuthorityKeys, genesis, operator [32]byte) error {
	message := slices.Concat([]byte(authorityKeyDomain), genesis[:], operator[:], keys.Aura[:], keys.Grandpa[:])
	if !ed25519.Verify(keys.Grandpa[:], message, keys.GrandpaProof[:]) {
		return fmt.Errorf("these keys were not made for operator 0x%x on this chain", operator)
	}
	return nil
}

// MakeAuthorityKeys has the node behind rpc make two new keys in its own
// keystore for operator. The node answers this only on its private RPC port.
func MakeAuthorityKeys(ctx context.Context, rpc *RPCClient, operator [32]byte) (AuthorityKeys, error) {
	var made struct {
		Keys  string `json:"keys"`
		Proof string `json:"proof"`
	}
	if err := rpc.call(ctx, "author_rotateKeysWithOwner", []any{"0x" + hex.EncodeToString(operator[:])}, &made); err != nil {
		return AuthorityKeys{}, err
	}
	value, err := hex.DecodeString(strings.TrimPrefix(made.Keys, "0x") + strings.TrimPrefix(made.Proof, "0x"))
	if err != nil {
		return AuthorityKeys{}, fmt.Errorf("the node's keys are not hex: %w", err)
	}
	return ParseAuthorityKeys(value)
}

// VoterListNumber returns the number the node behind rpc gives the present list
// of finality voters. Its votes carry it, so the chain has to count the same.
func VoterListNumber(ctx context.Context, rpc *RPCClient) (uint64, error) {
	var state struct {
		SetID *uint64 `json:"setId"`
	}
	if err := rpc.call(ctx, "grandpa_roundState", []any{}, &state); err != nil {
		return 0, fmt.Errorf("read the number of the list of voters from the node: %w", err)
	}
	if state.SetID == nil {
		return 0, errors.New("the node did not give the number of the list of voters")
	}
	return *state.SetID, nil
}

// AuthorityState is what the chain holds about its authorities in one block.
type AuthorityState struct {
	// AuraKeys and GrandpaKeys are the lists in force.
	AuraKeys, GrandpaKeys [][32]byte
	// Places is empty until governance adopted the authorities.
	Places []AuthorityPlace
	// SetID is the number of the present list of voters, as the chain counts it.
	SetID uint64
	// Waiting is true from a change of Places until the next block.
	Waiting bool
}

// ReadFinalizedAuthorities reads the authorities at the finalized head.
func ReadFinalizedAuthorities(ctx context.Context, rpc *RPCClient) (AuthorityState, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return AuthorityState{}, err
	}
	return readAuthorities(ctx, rpc, head)
}

func readAuthorities(ctx context.Context, rpc *RPCClient, blockHash string) (AuthorityState, error) {
	var keys []string
	for _, item := range [][2]string{
		{"Aura", "Authorities"}, {"Grandpa", "Authorities"}, {"Authorities", "Places"},
		{"Grandpa", "CurrentSetId"}, {"Authorities", "ChangeWaits"},
	} {
		keys = append(keys, "0x"+hex.EncodeToString(append(twox128([]byte(item[0])), twox128([]byte(item[1]))...)))
	}
	var values [5][]byte
	var state AuthorityState
	for i, key := range keys {
		value, found, err := rpc.Storage(ctx, key, blockHash)
		if err != nil {
			return AuthorityState{}, err
		}
		values[i] = value
		if i == 4 {
			state.Waiting = found
		}
	}
	err := eachFixed(values[0], 32, func(item []byte) { state.AuraKeys = append(state.AuraKeys, [32]byte(item)) })
	if err != nil {
		return AuthorityState{}, fmt.Errorf("decode the block producers: %w", err)
	}
	err = eachFixed(values[1], 32+8, func(item []byte) { state.GrandpaKeys = append(state.GrandpaKeys, [32]byte(item[:32])) })
	if err != nil {
		return AuthorityState{}, fmt.Errorf("decode the finality voters: %w", err)
	}
	err = eachFixed(values[2], authorityPlaceSize, func(item []byte) {
		state.Places = append(state.Places, AuthorityPlace{
			Operator:  [32]byte(item[:32]),
			Aura:      [32]byte(item[32:64]),
			Grandpa:   [32]byte(item[64:96]),
			KeysSince: binary.LittleEndian.Uint32(item[96:]),
		})
	})
	if err != nil {
		return AuthorityState{}, fmt.Errorf("decode the authorities: %w", err)
	}
	if len(values[3]) != 0 {
		if len(values[3]) != 8 {
			return AuthorityState{}, fmt.Errorf("the number of the list of voters is %d bytes, want 8", len(values[3]))
		}
		state.SetID = binary.LittleEndian.Uint64(values[3])
	}
	return state, nil
}

// eachFixed visits a SCALE list of items of size bytes. No value is an empty list.
func eachFixed(value []byte, size int, visit func(item []byte)) error {
	if len(value) == 0 {
		return nil
	}
	count, offset, err := decodeCompactUint(value)
	if err != nil {
		return err
	}
	if count > maxAuthorities || len(value) != offset+int(count)*size {
		return fmt.Errorf("%d bytes do not hold a list of %d", len(value), count)
	}
	for rest := value[offset:]; len(rest) > 0; rest = rest[size:] {
		visit(rest[:size])
	}
	return nil
}

// AdoptAuthoritiesCall names operators, in the order of the chain's own lists,
// for the present authorities. setID is what VoterListNumber read.
func AdoptAuthoritiesCall(state AuthorityState, operators [][32]byte, setID uint64) ([]byte, error) {
	if len(state.AuraKeys) != len(state.GrandpaKeys) {
		return nil, fmt.Errorf("the chain has %d block producers and %d finality voters", len(state.AuraKeys), len(state.GrandpaKeys))
	}
	if len(operators) != len(state.AuraKeys) {
		return nil, fmt.Errorf("the chain has %d authorities, and %d operators were given", len(state.AuraKeys), len(operators))
	}
	call := append([]byte{authoritiesPalletIndex, adoptAuthoritiesCallIndex}, compactUint(uint64(len(operators)))...)
	for i, operator := range operators {
		if slices.Contains(operators[:i], operator) {
			return nil, fmt.Errorf("operator 0x%x is given twice", operator)
		}
		call = slices.Concat(call, operator[:], state.AuraKeys[i][:], state.GrandpaKeys[i][:])
	}
	return binary.LittleEndian.AppendUint64(call, setID), nil
}

// AdmitAuthorityCall gives operator a place with keys.
func AdmitAuthorityCall(operator [32]byte, keys AuthorityKeys) []byte {
	return slices.Concat([]byte{authoritiesPalletIndex, admitAuthorityCallIndex}, operator[:], keys.Bytes())
}

// RemoveAuthorityCall takes operator's place away.
func RemoveAuthorityCall(operator [32]byte) []byte {
	return append([]byte{authoritiesPalletIndex, removeAuthorityCallIndex}, operator[:]...)
}

// SetAuthorityOperatorCall gives old's place, keys unchanged, to replacement.
func SetAuthorityOperatorCall(old, replacement [32]byte) []byte {
	return slices.Concat([]byte{authoritiesPalletIndex, setAuthorityOperatorCallIndex}, old[:], replacement[:])
}

// AuthorityProposal is a governance call of pallet-authorities, decoded.
type AuthorityProposal struct {
	// Adopt holds the whole list, and SetID its number, for adopt only.
	Adopt []AuthorityPlace
	SetID uint64
	// Admit, Remove, or Old with New: one of them for the other calls.
	Admit    *AuthorityPlace
	Remove   *[32]byte
	Old, New *[32]byte
}

// ParseAuthorityProposal decodes a governance call of pallet-authorities. ok is
// false for any other call.
func ParseAuthorityProposal(call []byte) (proposal AuthorityProposal, ok bool) {
	if len(call) < 2 || call[0] != authoritiesPalletIndex {
		return proposal, false
	}
	account := func(at int) *[32]byte {
		value := [32]byte(call[at : at+32])
		return &value
	}
	switch call[1] {
	case adoptAuthoritiesCallIndex:
		if len(call) < 2+8 {
			return proposal, false
		}
		end := len(call) - 8
		err := eachFixed(call[2:end], 3*32, func(item []byte) {
			proposal.Adopt = append(proposal.Adopt, AuthorityPlace{
				Operator: [32]byte(item[:32]), Aura: [32]byte(item[32:64]), Grandpa: [32]byte(item[64:]),
			})
		})
		proposal.SetID = binary.LittleEndian.Uint64(call[end:])
		return proposal, err == nil && len(proposal.Adopt) > 0
	case admitAuthorityCallIndex:
		if len(call) != 2+32+len(AuthorityKeys{}.Bytes()) {
			return proposal, false
		}
		proposal.Admit = &AuthorityPlace{Operator: *account(2), Aura: *account(34), Grandpa: *account(66)}
	case removeAuthorityCallIndex:
		if len(call) != 2+32 {
			return proposal, false
		}
		proposal.Remove = account(2)
	case setAuthorityOperatorCallIndex:
		if len(call) != 2+64 {
			return proposal, false
		}
		proposal.Old, proposal.New = account(2), account(34)
	default:
		return proposal, false
	}
	return proposal, true
}

// Describe says what the proposal does.
func (p AuthorityProposal) Describe() string {
	switch {
	case p.Admit != nil:
		return fmt.Sprintf("admit(operator 0x%x): make it a chain authority with block key 0x%x and finality key 0x%x", p.Admit.Operator, p.Admit.Aura, p.Admit.Grandpa)
	case p.Remove != nil:
		return fmt.Sprintf("remove(operator 0x%x): REMOVE this chain authority", *p.Remove)
	case p.Old != nil:
		return fmt.Sprintf("set_operator: the chain authority of 0x%x is run by 0x%x from now on, with the same keys", *p.Old, *p.New)
	}
	var text strings.Builder
	fmt.Fprintf(&text, "adopt: name the operators of the present chain authorities, whose list of voters is number %d", p.SetID)
	for _, place := range p.Adopt {
		fmt.Fprintf(&text, "\n  0x%x runs block key 0x%x and finality key 0x%x", place.Operator, place.Aura, place.Grandpa)
	}
	return text.String()
}

// TookEffect says whether the chain shows what the proposal should have written.
func (p AuthorityProposal) TookEffect(state AuthorityState) bool {
	at := func(operator [32]byte) *AuthorityPlace {
		for i := range state.Places {
			if state.Places[i].Operator == operator {
				return &state.Places[i]
			}
		}
		return nil
	}
	holds := func(want AuthorityPlace) bool {
		got := at(want.Operator)
		return got != nil && got.Aura == want.Aura && got.Grandpa == want.Grandpa
	}
	switch {
	case p.Admit != nil:
		return holds(*p.Admit)
	case p.Remove != nil:
		return len(state.Places) > 0 && at(*p.Remove) == nil
	case p.Old != nil:
		return at(*p.Old) == nil && at(*p.New) != nil
	}
	for _, place := range p.Adopt {
		if !holds(place) {
			return false
		}
	}
	return len(state.Places) == len(p.Adopt) && state.SetID == p.SetID
}

// CheckAuthorityProposal says why the proposal would fail, or do harm, on the
// chain as this member's own node sees it. For adopt it compares the number of
// the list with the one this node's votes carry.
func CheckAuthorityProposal(ctx context.Context, rpc *RPCClient, p AuthorityProposal) error {
	state, err := ReadFinalizedAuthorities(ctx, rpc)
	if err != nil {
		return err
	}
	if len(p.Adopt) == 0 {
		if len(state.Places) == 0 {
			return errors.New("governance has not adopted the present authorities yet")
		}
		return nil
	}
	setID, err := VoterListNumber(ctx, rpc)
	if err != nil {
		return err
	}
	if setID != p.SetID {
		return fmt.Errorf("the proposal numbers the list of voters %d, and this node %d", p.SetID, setID)
	}
	var aura, grandpa [][32]byte
	for _, place := range p.Adopt {
		aura, grandpa = append(aura, place.Aura), append(grandpa, place.Grandpa)
	}
	if !sameKeys(aura, state.AuraKeys) || !sameKeys(grandpa, state.GrandpaKeys) {
		return errors.New("the proposal does not hold the keys the chain has now")
	}
	return nil
}

func sameKeys(a, b [][32]byte) bool {
	order := func(x, y [32]byte) int { return bytes.Compare(x[:], y[:]) }
	return slices.Equal(slices.SortedFunc(slices.Values(a), order), slices.SortedFunc(slices.Values(b), order))
}

// ReplaceAuthorityKeys gives this account's authority the new keys. The old ones
// keep voting until the block that applies the change is finalized.
func (r *Registrar) ReplaceAuthorityKeys(ctx context.Context, keys AuthorityKeys) (Included, error) {
	call := append([]byte{authoritiesPalletIndex, replaceAuthorityKeysCallIndex}, keys.Bytes()...)
	return r.submitIncluded(ctx, call, false)
}

// DoubleVoteProof is an encoded proof that a finality voter voted twice, as a
// node logs it.
type DoubleVoteProof []byte

// ParseDoubleVote checks the shape of a logged proof; the chain checks the votes.
func ParseDoubleVote(value []byte) (DoubleVoteProof, error) {
	if len(value) != doubleVoteSize || value[8] > 1 {
		return nil, fmt.Errorf("a double vote proof is %d bytes, and byte 9 is the kind of vote (0 or 1)", doubleVoteSize)
	}
	return DoubleVoteProof(value), nil
}

// SetID is the number of the list both votes carry.
func (p DoubleVoteProof) SetID() uint64 { return binary.LittleEndian.Uint64(p) }

// Round is the round of both votes.
func (p DoubleVoteProof) Round() uint64 { return binary.LittleEndian.Uint64(p[9:]) }

// Voter is the key that voted twice.
func (p DoubleVoteProof) Voter() [32]byte { return [32]byte(p[17:49]) }

// ReportDoubleVote sends the proof. The chain takes the authority's place away
// when more than four remain, and records the vote otherwise.
func (r *Registrar) ReportDoubleVote(ctx context.Context, proof DoubleVoteProof) (Included, error) {
	call := append([]byte{authoritiesPalletIndex, reportDoubleVoteCallIndex}, proof...)
	return r.submitIncluded(ctx, call, false)
}
