//! ADR-065 §6: from the finalized membership of a lease's network and the peer
//! records received, the peer set the lease should have right now.
//!
//! Pure: the caller reads the chain and the mailboxes, verifies each record's
//! signature and decrypts it, then applies the result through the helper.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::helper::usable_address;
use crate::protocol::{Handshake, Peer};
use crate::secret::Key;

/// A handshake older than this means unreachable (ADR-065 §6).
pub const UNREACHABLE_AFTER_SECS: u64 = 180;
/// Below this, a port could be another host's well-known service.
pub const MIN_PEER_PORT: u16 = 1024;

/// A member of the network, as finalized state has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub lease_id: u64,
    pub slot: u8,
    /// The key the lease's provider published, if any.
    pub wg_public_key: Option<Key>,
    /// Created or Active.
    pub open: bool,
    pub end_block: u64,
    /// The key its provider signs with now (`Keys.CurrentKey`, or the
    /// account).
    pub signer: [u8; 32],
}

/// The own end of a pair: what a record must have been built for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub consumer: [u8; 32],
    pub network_tag: [u8; 32],
    pub public_key: Key,
}

/// A peer record whose signature and decryption already succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub sender_lease_id: u64,
    /// The account of the sender lease's provider.
    pub sender_node: [u8; 32],
    /// The key that signed it.
    pub signer: [u8; 32],
    /// The network and the recipient key it was built for.
    pub consumer: [u8; 32],
    pub network_tag: [u8; 32],
    pub recipient_key: Key,
    pub wg_public_key: Key,
    pub endpoint: Option<SocketAddr>,
    pub preshared_key: Key,
    pub sequence: u64,
    pub deadline_block: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("sequence not greater than the last accepted")]
    Replayed,
    #[error("deadline block passed")]
    Expired,
    #[error("key differs from the one on-chain")]
    KeyMismatch,
    #[error("built for another network or recipient key")]
    NotForHere,
    #[error("sequence above the deadline block")]
    Sequence,
    #[error("endpoint refused: {0}")]
    Endpoint(&'static str),
}

impl PeerRecord {
    fn built_for(&self, own: &Recipient) -> bool {
        self.consumer == own.consumer
            && self.network_tag == own.network_tag
            && self.recipient_key == own.public_key
    }
}

/// The records accepted so far, and each sender's highest sequence.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RecordBook {
    records: BTreeMap<u64, PeerRecord>,
    /// By sender: the key that signed, and its highest sequence. Another key
    /// starts again.
    sequences: BTreeMap<u64, ([u8; 32], u64)>,
}

impl RecordBook {
    /// The record held from a lease.
    pub fn record(&self, sender_lease_id: u64) -> Option<&PeerRecord> {
        self.records.get(&sender_lease_id)
    }

    /// Who sent each record, and the address it names.
    pub fn addresses(&self) -> impl Iterator<Item = ([u8; 32], Option<IpAddr>)> + '_ {
        self.records
            .values()
            .map(|r| (r.sender_node, r.endpoint.map(|e| e.ip())))
    }

    /// Drops the records, keeping each sender's sequence: for a lease whose
    /// key is gone, since the pre-shared key was bound to it.
    pub fn forget_records(&mut self) {
        self.records.clear();
    }

    /// `refuse_endpoint` gives the reason an address may not be dialled, or
    /// `None`. The Agent passes its non-public address rule.
    pub fn accept(
        &mut self,
        record: PeerRecord,
        sender: &Member,
        own: &Recipient,
        finalized_block: u64,
        refuse_endpoint: impl Fn(IpAddr) -> Option<&'static str>,
    ) -> Result<(), RecordError> {
        if record.deadline_block <= finalized_block {
            return Err(RecordError::Expired);
        }
        // Checked against this pass's view: the record may have been read
        // against an older one.
        if sender.lease_id != record.sender_lease_id
            || sender.wg_public_key.as_ref() != Some(&record.wg_public_key)
            || sender.signer != record.signer
        {
            return Err(RecordError::KeyMismatch);
        }
        if !record.built_for(own) {
            return Err(RecordError::NotForHere);
        }
        // So that no record leaves a floor the next ones cannot pass.
        if record.sequence > record.deadline_block {
            return Err(RecordError::Sequence);
        }
        let last = self.sequences.get(&record.sender_lease_id);
        if last.is_some_and(|&(signer, last)| signer == record.signer && record.sequence <= last) {
            return Err(RecordError::Replayed);
        }
        if let Some(endpoint) = record.endpoint {
            // What the helper would refuse, and the whole peer set with it.
            if endpoint.port() < MIN_PEER_PORT || !usable_address(endpoint.ip()) {
                return Err(RecordError::Endpoint("not another host's address"));
            }
            if let Some(reason) = refuse_endpoint(endpoint.ip()) {
                return Err(RecordError::Endpoint(reason));
            }
        }
        self.sequences
            .insert(record.sender_lease_id, (record.signer, record.sequence));
        self.records.insert(record.sender_lease_id, record);
        Ok(())
    }
}

/// The finalized view the decision is taken on. Never built from best-block.
pub struct View<'a> {
    pub own_lease_id: u64,
    pub finalized_block: u64,
    /// How many blocks old the finalized head is.
    pub finality_lag: u64,
    pub max_finality_lag: u64,
    pub own: &'a Recipient,
    /// The current pre-shared key of a peer lease, when this end makes it: it
    /// replaces the one an accepted record kept.
    pub preshared: &'a BTreeMap<u64, Key>,
    /// The members of the own lease's network; empty if it is in none.
    pub members: &'a [Member],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    Configured,
    NoKey,
    NoRecord,
    /// Another live member shows the same key. WireGuard knows a peer by its
    /// key, so neither is configured.
    KeyRepeated,
    KeyMismatch,
    /// Configured from a record past its deadline: nothing on chain changed,
    /// so the peer stays, but its address is hardly dialled.
    OldRecord,
    LeaseEnded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Desired {
    /// The own lease has left or ended: remove the interface and the key.
    Detach,
    /// The chain view is too old to trust: keep the interface, drop every
    /// peer. Workloads keep running.
    Stale,
    Peers {
        peers: Vec<Peer>,
        states: Vec<(u64, PeerState)>,
    },
}

fn live(member: &Member, block: u64) -> bool {
    member.open && block < member.end_block
}

pub fn desired(view: &View<'_>, book: &RecordBook) -> Desired {
    let block = view.finalized_block;
    // Expiry holds even on a stale view: the end block is already known, and
    // at least `block + finality_lag` has passed.
    let now = block.saturating_add(view.finality_lag);
    let own = view
        .members
        .iter()
        .find(|m| m.lease_id == view.own_lease_id);
    if !own.is_some_and(|own| live(own, now)) {
        return Desired::Detach;
    }
    if view.finality_lag > view.max_finality_lag {
        return Desired::Stale;
    }
    let mut shown: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for member in view.members.iter().filter(|m| live(m, now)) {
        if let Some(key) = &member.wg_public_key {
            *shown.entry(key.0).or_default() += 1;
        }
    }
    let mut peers = Vec::new();
    let mut states = Vec::new();
    for member in view.members {
        if member.lease_id == view.own_lease_id {
            continue;
        }
        let state = match (&member.wg_public_key, book.records.get(&member.lease_id)) {
            _ if !live(member, now) => PeerState::LeaseEnded,
            (None, _) => PeerState::NoKey,
            (Some(key), _) if shown.get(&key.0).is_some_and(|&n| n > 1) => PeerState::KeyRepeated,
            (Some(_), None) => PeerState::NoRecord,
            (Some(key), Some(record))
                if record.wg_public_key != *key || record.signer != member.signer =>
            {
                PeerState::KeyMismatch
            }
            (Some(_), Some(record)) if !record.built_for(view.own) => PeerState::NoRecord,
            (Some(key), Some(record)) => {
                let preshared_key = view.preshared.get(&member.lease_id);
                peers.push(Peer {
                    public_key: key.clone(),
                    slot: member.slot,
                    endpoint: record.endpoint,
                    preshared_key: preshared_key.unwrap_or(&record.preshared_key).clone(),
                    forget_endpoint: false,
                });
                if record.deadline_block <= now {
                    PeerState::OldRecord
                } else {
                    PeerState::Configured
                }
            }
        };
        states.push((member.lease_id, state));
    }
    Desired::Peers { peers, states }
}

/// Whether a configured peer is actually connected. Never reported as
/// connected without a recent handshake.
pub fn reachable(handshake: Option<&Handshake>, now_unix: u64) -> bool {
    handshake
        .and_then(|h| h.at)
        .is_some_and(|at| now_unix.saturating_sub(at) <= UNREACHABLE_AFTER_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: u64 = 1;
    const OTHER: u64 = 2;

    fn member(lease_id: u64, slot: u8) -> Member {
        Member {
            lease_id,
            slot,
            wg_public_key: Some(Key([lease_id as u8; 32])),
            open: true,
            end_block: 1_000,
            signer: [9; 32],
        }
    }

    fn record(sequence: u64) -> PeerRecord {
        PeerRecord {
            sender_node: [9; 32],
            signer: [9; 32],
            consumer: [7; 32],
            network_tag: [8; 32],
            recipient_key: Key([OWN as u8; 32]),
            sender_lease_id: OTHER,
            wg_public_key: Key([OTHER as u8; 32]),
            endpoint: Some("203.0.113.9:51820".parse().unwrap()),
            preshared_key: Key([5; 32]),
            sequence,
            deadline_block: 500,
        }
    }

    fn any_address(_: IpAddr) -> Option<&'static str> {
        None
    }

    fn own() -> Recipient {
        Recipient {
            consumer: [7; 32],
            network_tag: [8; 32],
            public_key: Key([OWN as u8; 32]),
        }
    }

    static NONE: BTreeMap<u64, Key> = BTreeMap::new();

    fn view(members: &[Member]) -> View<'_> {
        View {
            own_lease_id: OWN,
            finalized_block: 100,
            finality_lag: 2,
            max_finality_lag: 20,
            own: Box::leak(Box::new(own())),
            preshared: &NONE,
            members,
        }
    }

    fn book() -> RecordBook {
        let mut book = RecordBook::default();
        book.accept(record(1), &member(OTHER, 1), &own(), 100, any_address)
            .unwrap();
        book
    }

    fn peer_states(desired: Desired) -> (usize, Vec<(u64, PeerState)>) {
        match desired {
            Desired::Peers { peers, states } => (peers.len(), states),
            other => panic!("expected peers, got {other:?}"),
        }
    }

    #[test]
    fn a_member_with_key_and_record_is_configured() {
        let members = [member(OWN, 0), member(OTHER, 1)];
        let Desired::Peers { peers, states } = desired(&view(&members), &book()) else {
            panic!("expected peers");
        };
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].slot, 1);
        assert_eq!(peers[0].preshared_key, Key([5; 32]));
        assert_eq!(states, vec![(OTHER, PeerState::Configured)]);
    }

    #[test]
    fn a_lease_in_no_network_or_ended_is_detached() {
        assert_eq!(desired(&view(&[]), &book()), Desired::Detach);
        let outsider = [member(OTHER, 1)];
        assert_eq!(desired(&view(&outsider), &book()), Desired::Detach);
        let mut own = member(OWN, 0);
        own.end_block = 102;
        let members = [own, member(OTHER, 1)];
        assert_eq!(desired(&view(&members), &book()), Desired::Detach);
    }

    #[test]
    fn revocation_and_expiry_drop_the_peer() {
        // Left the network: it is simply no longer a member.
        let alone = [member(OWN, 0)];
        assert_eq!(peer_states(desired(&view(&alone), &book())).0, 0);

        // Past its end block, with no terminal transition written.
        let mut other = member(OTHER, 1);
        other.end_block = 102;
        let members = [member(OWN, 0), other];
        assert_eq!(
            peer_states(desired(&view(&members), &book())),
            (0, vec![(OTHER, PeerState::LeaseEnded)])
        );

        // Key rotated on-chain since the record.
        let mut rotated = member(OTHER, 1);
        rotated.wg_public_key = Some(Key([9; 32]));
        let members = [member(OWN, 0), rotated];
        assert_eq!(
            peer_states(desired(&view(&members), &book())),
            (0, vec![(OTHER, PeerState::KeyMismatch)])
        );

        // Past the record's deadline nothing on chain has changed: the peer
        // stays, marked.
        let members = [member(OWN, 0), member(OTHER, 1)];
        let mut late = view(&members);
        late.finalized_block = 498;
        assert_eq!(
            peer_states(desired(&late, &book())),
            (1, vec![(OTHER, PeerState::OldRecord)])
        );

        // The provider replaced its signing key.
        let mut rekeyed = member(OTHER, 1);
        rekeyed.signer = [1; 32];
        let members = [member(OWN, 0), rekeyed];
        assert_eq!(
            peer_states(desired(&view(&members), &book())),
            (0, vec![(OTHER, PeerState::KeyMismatch)])
        );
    }

    #[test]
    fn a_stale_view_drops_every_peer() {
        let members = [member(OWN, 0), member(OTHER, 1)];
        let mut stale = view(&members);
        stale.finality_lag = 20;
        assert_eq!(peer_states(desired(&stale, &book())).0, 1);
        stale.finality_lag = 21;
        assert_eq!(desired(&stale, &book()), Desired::Stale);
    }

    #[test]
    fn missing_key_or_record_is_reported_not_configured() {
        let mut keyless = member(OTHER, 1);
        keyless.wg_public_key = None;
        let members = [member(OWN, 0), keyless];
        assert_eq!(
            peer_states(desired(&view(&members), &book())),
            (0, vec![(OTHER, PeerState::NoKey)])
        );
        let members = [member(OWN, 0), member(OTHER, 1)];
        assert_eq!(
            peer_states(desired(&view(&members), &RecordBook::default())),
            (0, vec![(OTHER, PeerState::NoRecord)])
        );
    }

    #[test]
    fn records_are_refused_when_replayed_expired_forged_or_private() {
        let sender = member(OTHER, 1);
        let mut book = book();
        assert_eq!(
            book.accept(record(1), &sender, &own(), 100, any_address),
            Err(RecordError::Replayed)
        );
        assert_eq!(
            book.accept(record(2), &sender, &own(), 500, any_address),
            Err(RecordError::Expired)
        );
        // A peer advertising a key it does not hold on-chain.
        let mut forged = record(2);
        forged.wg_public_key = Key([8; 32]);
        assert_eq!(
            book.accept(forged, &sender, &own(), 100, any_address),
            Err(RecordError::KeyMismatch)
        );
        assert_eq!(
            book.accept(record(2), &sender, &own(), 100, |_| Some("private")),
            Err(RecordError::Endpoint("private"))
        );
        // Below what the helper takes, whatever the Agent's rule says.
        for unusable in ["203.0.113.9:0", "127.0.0.1:51820", "0.0.0.0:51820"] {
            let mut record = record(2);
            record.endpoint = Some(unusable.parse().unwrap());
            assert!(
                matches!(
                    book.accept(record, &sender, &own(), 100, any_address),
                    Err(RecordError::Endpoint(_))
                ),
                "{unusable}"
            );
        }
        // A refused record consumes no sequence number.
        assert_eq!(
            book.accept(record(2), &sender, &own(), 100, any_address),
            Ok(())
        );
        // Nor does a restart reopen the old ones.
        let saved = serde_json::to_vec(&book).unwrap();
        let mut restarted: RecordBook = serde_json::from_slice(&saved).unwrap();
        assert_eq!(
            restarted.accept(record(2), &sender, &own(), 100, any_address),
            Err(RecordError::Replayed)
        );
    }

    #[test]
    fn a_new_signing_key_starts_the_sequence_again() {
        let mut book = book();
        let mut sender = member(OTHER, 1);
        let mut high = record(400);
        assert_eq!(
            book.accept(high.clone(), &sender, &own(), 100, any_address),
            Ok(())
        );
        // Under a replaced key nothing is taken, and its floor does not bind
        // the new one.
        sender.signer = [1; 32];
        high.sequence = 450;
        assert_eq!(
            book.accept(high.clone(), &sender, &own(), 100, any_address),
            Err(RecordError::KeyMismatch)
        );
        high.signer = [1; 32];
        high.sequence = 101;
        assert_eq!(
            book.accept(high.clone(), &sender, &own(), 100, any_address),
            Ok(())
        );
        high.sequence = 501;
        assert_eq!(
            book.accept(high.clone(), &sender, &own(), 100, any_address),
            Err(RecordError::Sequence)
        );
        high.sequence = 102;
        high.recipient_key = Key([3; 32]);
        assert_eq!(
            book.accept(high.clone(), &sender, &own(), 100, any_address),
            Err(RecordError::NotForHere)
        );
        high.recipient_key = own().public_key;
        high.endpoint = Some("203.0.113.9:443".parse().unwrap());
        assert!(matches!(
            book.accept(high, &sender, &own(), 100, any_address),
            Err(RecordError::Endpoint(_))
        ));
    }

    #[test]
    fn the_current_preshared_key_replaces_a_records() {
        let members = [member(OWN, 0), member(OTHER, 1)];
        let current = BTreeMap::from([(OTHER, Key([6; 32]))]);
        let mut with_current = view(&members);
        with_current.preshared = &current;
        let Desired::Peers { peers, .. } = desired(&with_current, &book()) else {
            panic!("expected peers");
        };
        assert_eq!(peers[0].preshared_key, Key([6; 32]));
    }

    #[test]
    fn only_a_recent_handshake_counts_as_reachable() {
        let at = |at| Handshake {
            public_key: Key([0; 32]),
            at,
            endpoint: None,
        };
        assert!(reachable(Some(&at(Some(1_000))), 1_180));
        assert!(!reachable(Some(&at(Some(1_000))), 1_181));
        assert!(!reachable(Some(&at(None)), 1_000));
        assert!(!reachable(None, 1_000));
    }
}
