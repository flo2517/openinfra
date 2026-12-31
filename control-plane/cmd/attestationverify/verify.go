package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/openinfra/network/internal/eventlog"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// Report is what the offline check established for one provider's export.
type Report struct {
	ProviderID string
	Subjects   []SubjectReport
}

// SubjectReport is one workload's attestation chain.
type SubjectReport struct {
	SubjectID string
	Entries   int
	// LastSequence is the last event the export holds.
	LastSequence uint64
	LeaseID      uint64
	Anchor       [32]byte
}

// verifyExport checks a provider's exported attestation chains offline. It
// needs no network: each entry's signature and event_id, the links within
// each workload chain, the signer's key, the subject naming, and that each
// entry carries a chain anchor. It does NOT check that the anchor block is
// finalized or canonical on the chain; that needs chain state, which an
// offline tool does not have. The report says so.
func verifyExport(envelopes []*sharedv1.EventEnvelope, providerID string, pinnedKey [32]byte) (Report, error) {
	report := Report{ProviderID: providerID}
	if providerID == "" {
		return report, errors.New("provider id is required")
	}
	if len(envelopes) == 0 {
		return report, errors.New("the export holds no event: nothing was verified")
	}
	bySubject := map[string][]eventlog.Entry{}
	for i, envelope := range envelopes {
		entry, err := entryFromEnvelope(envelope)
		if err != nil {
			return report, fmt.Errorf("envelope %d: %w", i, err)
		}
		if envelope.GetEventId() != hex.EncodeToString(entry.EventID[:]) {
			return report, fmt.Errorf("envelope %d: event_id does not match its contents", i)
		}
		if entry.SubjectType != eventlog.SubjectProviderAttested {
			return report, fmt.Errorf("envelope %d: subject %q is not PROVIDER_ATTESTED", i, entry.SubjectType)
		}
		prefix := providerID + ":"
		if !bytes.HasPrefix(entry.SubjectID, []byte(prefix)) {
			return report, fmt.Errorf("envelope %d: subject %q does not belong to provider %q", i, entry.SubjectID, providerID)
		}
		if entry.SignerPublicKey != pinnedKey {
			return report, fmt.Errorf("envelope %d: signed by a key other than the provider's pinned key", i)
		}
		if entry.ChainAnchor == nil {
			return report, fmt.Errorf("envelope %d: no chain anchor", i)
		}
		if entry.ChainAnchor.BlockHash == [32]byte{} {
			return report, fmt.Errorf("envelope %d: chain anchor has an empty block hash", i)
		}
		key := string(entry.SubjectID)
		bySubject[key] = append(bySubject[key], entry)
	}

	subjects := make([]string, 0, len(bySubject))
	for subject := range bySubject {
		subjects = append(subjects, subject)
	}
	sort.Strings(subjects)
	for _, subject := range subjects {
		entries := bySubject[subject]
		sort.Slice(entries, func(a, b int) bool { return entries[a].Sequence < entries[b].Sequence })
		if err := eventlog.VerifyChain(entries); err != nil {
			return report, fmt.Errorf("subject %q: %w", subject, err)
		}
		if err := eventlog.VerifyProviderSnapshots(entries); err != nil {
			return report, fmt.Errorf("subject %q: %w", subject, err)
		}
		last := entries[len(entries)-1]
		report.Subjects = append(report.Subjects, SubjectReport{
			SubjectID: subject,
			Entries:   len(entries),

			LastSequence: last.Sequence,

			LeaseID: last.ChainAnchor.LeaseID,
			Anchor:  last.ChainAnchor.BlockHash,
		})
	}
	return report, nil
}

// entryFromEnvelope mirrors cmd/eventwitness's conversion, so both tools read
// the same wire shape the same way.
func entryFromEnvelope(envelope *sharedv1.EventEnvelope) (eventlog.Entry, error) {
	if envelope == nil {
		return eventlog.Entry{}, errors.New("nil event envelope")
	}
	if len(envelope.GetPrevEventHash()) != 32 || len(envelope.GetPayloadHash()) != 32 || len(envelope.GetSignerPublicKey()) != 32 || len(envelope.GetSignatureBytes()) != 64 {
		return eventlog.Entry{}, errors.New("event envelope has a malformed hash/key/signature length")
	}
	entry := eventlog.Entry{
		SubjectType: eventlog.SubjectType(envelope.GetSubjectType()),
		SubjectID:   envelope.GetSubjectId(),
		Sequence:    envelope.GetSequence(),
		EventType:   envelope.GetEventType(),
		Payload:     envelope.GetPayload(),
	}
	copy(entry.PrevEventHash[:], envelope.GetPrevEventHash())
	copy(entry.PayloadHash[:], envelope.GetPayloadHash())
	copy(entry.SignerPublicKey[:], envelope.GetSignerPublicKey())
	copy(entry.Signature[:], envelope.GetSignatureBytes())
	entry.CompositeSignature = envelope.GetCompositeSignature()
	entry.EventID = eventlog.EventID(entry.SubjectType, entry.SubjectID, entry.Sequence, entry.PrevEventHash, entry.EventType, entry.PayloadHash)
	if anchor := envelope.GetChainAnchor(); anchor != nil && len(anchor.GetBlockHash()) == 32 {
		chainAnchor := &eventlog.ChainAnchor{LeaseID: anchor.GetLeaseId()}
		copy(chainAnchor.BlockHash[:], anchor.GetBlockHash())
		entry.ChainAnchor = chainAnchor
	}
	return entry, nil
}
