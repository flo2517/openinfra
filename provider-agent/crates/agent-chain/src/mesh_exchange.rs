//! ADR-065 §3: sends each live peer of a meshed lease the record it lacks, and
//! reads what they sent. The mesh controller decides what to do with it.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use agent_core::identity::IdentityManager;
use agent_mesh::controller::{AccountId, Arrived, Head, NetworkTag, PeerRecords, Turn};
use agent_mesh::private_file;
use agent_mesh::reconcile::{Member, PeerRecord, MIN_PEER_PORT};
use agent_mesh::secret::Key;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::delivery::non_public_address_reason;
use crate::hybridkem::{PrivateKey, PublicKey};
use crate::peer_record::{self, Direction, LIFETIME_BLOCKS};
use crate::previous_keys::PreviousKeys;
use agent_mesh::controller::BlockHash;
use agent_mesh::helper::usable_address;

/// Records read from the mailboxes in one turn: a full network, several times
/// over.
const MAX_FETCHED: usize = 256;

/// The addresses a mesh neither advertises nor dials (ADR-065 §3): anything
/// not public, by the mailbox locators' own policy. A declared development
/// network allows private ones, never what the helper itself refuses.
pub fn address_rule(allow_non_public_dev: bool) -> fn(IpAddr) -> Option<&'static str> {
    if allow_non_public_dev {
        |ip| (!usable_address(ip)).then_some("not another host's address")
    } else {
        non_public_address_reason
    }
}

/// What finalized state says of a peer lease's provider (ADR-065 §8).
#[derive(Debug, Clone)]
pub struct Provider {
    /// The lease's provider account.
    pub account: [u8; 32],
    /// The key that signs for it now (ADR-049 Amendment 6).
    pub signer: [u8; 32],
    /// `EncryptionKeys`, the X-Wing key records to it are sealed to.
    pub encryption_key: Option<PublicKey>,
}

pub trait PeerDirectory: Send + Sync {
    fn provider(
        &self,
        at: BlockHash,
        lease_id: u64,
    ) -> impl Future<Output = Result<Option<Provider>, String>> + Send;
}

/// The mailboxes named for a lease. They are trusted for nothing but delivery.
pub trait PeerMailbox: Send + Sync {
    /// Puts each `(recipient lease, record)`, side by side, and answers for
    /// each in the same order.
    fn put_all(
        &self,
        records: Vec<(u64, Vec<u8>)>,
    ) -> impl Future<Output = Vec<Result<(), String>>> + Send;
    /// Everything held for the lease, from every mailbox named for it.
    fn get(&self, lease_id: u64) -> impl Future<Output = Result<Vec<Vec<u8>>, String>> + Send;
}

#[derive(Serialize, Deserialize)]
struct Encapsulation {
    /// What it was made for: the pair's keys and the peer's X-Wing key.
    binding: [u8; 32],
    bytes: Vec<u8>,
    preshared_key: Key,
}

/// What this lease last sent one peer.
#[derive(Default, Serialize, Deserialize)]
struct Sent {
    sequence: u64,
    deadline_block: u64,
    /// Digest of what the peer has; `None` until a send succeeds.
    content: Option<[u8; 32]>,
    /// Kept by the lower slot, so that a resend does not change the key.
    encapsulation: Option<Encapsulation>,
}

/// By own lease, then by peer lease, and the chain it was made on.
#[derive(Default, Serialize, Deserialize)]
struct SentState {
    genesis: [u8; 32],
    leases: BTreeMap<u64, BTreeMap<u64, Sent>>,
}

/// Passes follow every finalized head; the mailboxes are asked no more often
/// than this while a lease's view stays the same.
const EXCHANGE_EVERY: Duration = Duration::from_secs(9);

/// What an exchange has for one lease, and the one in flight.
struct Slot {
    /// When the last one was started, and for what view.
    asked: Option<(Instant, u8, Key, Vec<Member>)>,
    /// An exchange writes only while its lease still has the slot it was
    /// started for.
    id: u64,
    /// The chain it reads: what waits here is of no other.
    genesis: [u8; 32],
    task: Option<JoinHandle<()>>,
    records: Vec<PeerRecord>,
    /// By peer lease: its mesh key, and the pre-shared key this end made.
    preshared: BTreeMap<u64, (Key, Key)>,
}

/// A turn an exchange can keep past the pass that asked for it.
struct OwnedTurn {
    head: Head,
    lease_id: u64,
    consumer: AccountId,
    network_tag: NetworkTag,
    slot: u8,
    public_key: Key,
    listen_port: u16,
    members: Vec<Member>,
}

struct Inner<I, D, M> {
    identity: I,
    decryption_key: PrivateKey,
    /// The keys this Agent replaced: a record sealed to one of them is still read (RA10, #793).
    previous: PreviousKeys,
    directory: D,
    mailbox: M,
    /// The address advertised, from the Agent's configuration.
    address: Option<IpAddr>,
    path: PathBuf,
    /// Never held across network I/O.
    sent: Mutex<SentState>,
    slots: StdMutex<BTreeMap<u64, Slot>>,
    next_slot: AtomicU64,
}

pub struct MeshExchange<I, D, M> {
    inner: Arc<Inner<I, D, M>>,
}

/// A record to put, and what to remember once a mailbox holds it.
struct Outgoing {
    recipient: u64,
    record: Vec<u8>,
    content: [u8; 32],
    deadline_block: u64,
}

struct Peer<'a> {
    member: &'a Member,
    provider: Provider,
    /// From this lease to the peer, and back.
    outward: Direction,
    inward: Direction,
}

impl<I, D, M> MeshExchange<I, D, M>
where
    I: IdentityManager + 'static,
    D: PeerDirectory + 'static,
    M: PeerMailbox + 'static,
{
    /// The keys this exchange replaced. A peer record sealed to one of them is still read, so a rotation
    /// does not stop the mesh for the leases that were sealed before it (RA10, #793).
    pub fn with_previous_keys(mut self, previous: PreviousKeys) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("the exchange is not shared before it starts")
            .previous = previous;
        self
    }

    /// `refuse_address` is the Agent's rule for addresses that are not public
    /// (ADR-065 §3); an advertised address it refuses is an error.
    pub fn open(
        identity: I,
        decryption_key: PrivateKey,
        directory: D,
        mailbox: M,
        address: Option<IpAddr>,
        refuse_address: fn(IpAddr) -> Option<&'static str>,
        path: impl Into<PathBuf>,
    ) -> io::Result<Self> {
        if let Some(reason) = address.and_then(refuse_address) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the advertised mesh address is refused: {reason}"),
            ));
        }
        let path = path.into();
        // It holds pre-shared keys: read only as private as the key files.
        let sent = match fs::File::open(&path) {
            Ok(mut file) => {
                private_file::require_private(&file.metadata()?, "mesh exchange state file")?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                serde_json::from_slice(&bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "mesh exchange state")
                })?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => SentState::default(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                identity,
                decryption_key,
                previous: PreviousKeys::default(),
                directory,
                mailbox,
                address,
                path,
                sent: Mutex::new(sent),
                slots: StdMutex::new(BTreeMap::new()),
                next_slot: AtomicU64::new(0),
            }),
        })
    }
}

impl<I, D, M> Inner<I, D, M>
where
    I: IdentityManager,
    D: PeerDirectory,
    M: PeerMailbox,
{
    /// Opens a peer record with the current key, then with each key this exchange replaced. Only a record
    /// that does not open under a key moves on to the next one. Returns the key that opened it (RA10, #793).
    fn open_under_any_key(
        &self,
        bytes: &[u8],
        direction: &peer_record::Direction,
        sender_provider: &[u8; 32],
        finalized_block: u64,
    ) -> Result<(peer_record::Opened, PrivateKey), peer_record::Refusal> {
        let previous = self.previous.current();
        for key in std::iter::once(&self.decryption_key).chain(previous.iter()) {
            match peer_record::open(bytes, direction, sender_provider, finalized_block, key) {
                Ok(opened) => return Ok((opened, key.clone())),
                Err(peer_record::Refusal::Sealed) => continue,
                Err(refusal) => return Err(refusal),
            }
        }
        Err(peer_record::Refusal::Sealed)
    }

    fn slots(&self) -> MutexGuard<'_, BTreeMap<u64, Slot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the lease still has the slot an exchange was started for.
    fn current(&self, lease_id: u64, id: u64) -> bool {
        self.slots().get(&lease_id).is_some_and(|s| s.id == id)
    }

    fn save(&self, sent: &SentState) -> Result<(), String> {
        let bytes = serde_json::to_vec(sent).map_err(|error| error.to_string())?;
        private_file::replace(&self.path, &bytes).map_err(|error| error.to_string())
    }

    /// The present key of this Agent: what its records are signed with.
    async fn own_signer(&self) -> Result<String, String> {
        self.identity
            .get_public_key()
            .await
            .map_err(|error| error.to_string())
    }

    /// The members this lease may mesh with now, with what is needed to talk
    /// to each.
    async fn peers<'a>(&self, turn: &'a OwnedTurn) -> Vec<Peer<'a>> {
        let now = turn.head.number.saturating_add(turn.head.finality_lag);
        let mut peers = Vec::new();
        for member in &turn.members {
            if member.lease_id == turn.lease_id || !member.open || now >= member.end_block {
                continue;
            }
            let Some(key) = &member.wg_public_key else {
                continue;
            };
            let provider = match self
                .directory
                .provider(turn.head.hash, member.lease_id)
                .await
            {
                Ok(Some(provider)) => provider,
                Ok(None) => continue,
                Err(error) => {
                    debug!(lease_id = member.lease_id, %error, "cannot read a peer's provider");
                    continue;
                }
            };
            let outward = Direction {
                genesis: turn.head.genesis,
                consumer: turn.consumer,
                network_tag: turn.network_tag,
                sender_lease_id: turn.lease_id,
                recipient_lease_id: member.lease_id,
                sender_key: turn.public_key.0,
                recipient_key: key.0,
            };
            let inward = Direction {
                sender_lease_id: member.lease_id,
                recipient_lease_id: turn.lease_id,
                sender_key: key.0,
                recipient_key: turn.public_key.0,
                ..outward
            };
            peers.push(Peer {
                member,
                provider,
                outward,
                inward,
            });
        }
        peers
    }

    /// The record `peer` should be sent, if what it has is out of date or
    /// running out.
    async fn record_for(
        &self,
        turn: &OwnedTurn,
        peer: &Peer<'_>,
        signer: &str,
        state: &mut SentState,
    ) -> Result<Option<Outgoing>, String> {
        let Some(recipient) = &peer.provider.encryption_key else {
            return Ok(None);
        };
        let entry = state
            .leases
            .entry(turn.lease_id)
            .or_default()
            .entry(peer.member.lease_id)
            .or_default();
        if turn.slot < peer.member.slot {
            let mut bound = peer.outward.psk_info();
            bound.extend_from_slice(&recipient.to_bytes());
            let binding: [u8; 32] = Sha256::digest(&bound).into();
            if entry.encapsulation.as_ref().map(|e| e.binding) != Some(binding) {
                let (bytes, preshared_key) = peer.outward.encapsulate_psk(recipient)?;
                entry.encapsulation = Some(Encapsulation {
                    binding,
                    bytes,
                    preshared_key,
                });
            }
        } else {
            entry.encapsulation = None;
        }
        let endpoint = self
            .address
            .filter(|_| turn.listen_port >= MIN_PEER_PORT)
            .map(|ip| SocketAddr::new(ip, turn.listen_port));
        let encapsulation = entry.encapsulation.as_ref().map(|e| e.bytes.as_slice());
        let mut content = Sha256::new();
        content.update(peer.outward.psk_info());
        content.update(recipient.to_bytes());
        content.update(format!("{endpoint:?}"));
        content.update(encapsulation.unwrap_or_default());
        // A new signing key is sent at once: peers drop what the old one signed.
        content.update(signer);
        let content: [u8; 32] = content.finalize().into();

        let block = turn.head.number;
        let running_out = entry.deadline_block.saturating_sub(block) < LIFETIME_BLOCKS / 2;
        if entry.content == Some(content) && !running_out {
            return Ok(None);
        }
        // Not below the block number, so that a lost state file does not leave
        // the peer refusing everything sent after it.
        let sequence = entry.sequence.saturating_add(1).max(block);
        let deadline_block = block.saturating_add(LIFETIME_BLOCKS);
        let record = peer_record::seal(
            &self.identity,
            &peer.outward,
            sequence,
            deadline_block,
            recipient,
            endpoint,
            encapsulation,
        )
        .await?;
        entry.sequence = sequence;
        entry.content = None;
        Ok(Some(Outgoing {
            recipient: peer.member.lease_id,
            record,
            content,
            deadline_block,
        }))
    }

    /// Sends the peers what they lack. The state is not locked while the
    /// mailboxes are waited on.
    async fn send(&self, turn: &OwnedTurn, id: u64, peers: &[Peer<'_>]) {
        let signer = match self.own_signer().await {
            Ok(signer) => signer,
            Err(error) => {
                warn!(lease_id = turn.lease_id, %error, "cannot read the signing key");
                return;
            }
        };
        let outgoing = {
            let mut state = self.sent.lock().await;
            if !self.current(turn.lease_id, id) {
                return;
            }
            // What was made on another chain is made again.
            if state.genesis != turn.head.genesis {
                *state = SentState {
                    genesis: turn.head.genesis,
                    leases: BTreeMap::new(),
                };
            }
            let mut outgoing = Vec::new();
            for peer in peers {
                match self.record_for(turn, peer, &signer, &mut state).await {
                    Ok(record) => outgoing.extend(record),
                    Err(error) => {
                        warn!(lease_id = peer.member.lease_id, %error, "cannot make a peer record")
                    }
                }
            }
            // Saved before they leave, so that a sequence is never used twice.
            if !outgoing.is_empty() {
                if let Err(error) = self.save(&state) {
                    warn!(lease_id = turn.lease_id, %error, "cannot save the mesh exchange state");
                    return;
                }
            }
            let preshared = state.leases.get(&turn.lease_id).map(|sent| {
                peers
                    .iter()
                    .filter_map(|peer| {
                        let made = sent.get(&peer.member.lease_id)?.encapsulation.as_ref()?;
                        let key = Key(peer.inward.sender_key);
                        Some((peer.member.lease_id, (key, made.preshared_key.clone())))
                    })
                    .collect()
            });
            if let Some(slot) = self.slots().get_mut(&turn.lease_id) {
                slot.preshared = preshared.unwrap_or_default();
            }
            outgoing
        };
        if outgoing.is_empty() {
            return;
        }
        let records = outgoing
            .iter()
            .map(|o| (o.recipient, o.record.clone()))
            .collect();
        let results = self.mailbox.put_all(records).await;
        let mut state = self.sent.lock().await;
        if !self.current(turn.lease_id, id) {
            return;
        }
        for (sent, result) in outgoing.iter().zip(results) {
            if let Err(error) = result {
                warn!(lease_id = sent.recipient, %error, "cannot send a peer record");
                continue;
            }
            if let Some(entry) = state
                .leases
                .get_mut(&turn.lease_id)
                .and_then(|peers| peers.get_mut(&sent.recipient))
            {
                entry.content = Some(sent.content);
                entry.deadline_block = sent.deadline_block;
            }
        }
        if let Err(error) = self.save(&state) {
            warn!(lease_id = turn.lease_id, %error, "cannot save the mesh exchange state");
        }
    }

    /// The newest record of each peer among `fetched` that passes every check.
    fn read(
        &self,
        turn: &OwnedTurn,
        peers: &[Peer<'_>],
        fetched: &[Vec<u8>],
        state: &SentState,
    ) -> Vec<PeerRecord> {
        let mut newest: BTreeMap<u64, PeerRecord> = BTreeMap::new();
        // Only what claims to come from a member counts against the bound.
        let from_members = fetched.iter().filter_map(|bytes| {
            let sender = peer_record::claimed_sender(bytes)?;
            let peer = peers.iter().find(|p| p.member.lease_id == sender)?;
            Some((bytes, peer))
        });
        for (bytes, peer) in from_members.take(MAX_FETCHED) {
            let (opened, key) = match self.open_under_any_key(
                bytes,
                &peer.inward,
                &peer.provider.signer,
                turn.head.number,
            ) {
                Ok(opened) => opened,
                Err(refusal) => {
                    debug!(lease_id = turn.lease_id, %refusal, "peer record refused");
                    continue;
                }
            };
            // The lower slot's record carries the encapsulation, the higher
            // one's never does.
            let preshared_key = if peer.member.slot < turn.slot {
                opened.encapsulation.and_then(|encapsulation| {
                    peer.inward.decapsulate_psk(&key, &encapsulation).ok()
                })
            } else if opened.encapsulation.is_none() {
                state
                    .leases
                    .get(&turn.lease_id)
                    .and_then(|sent| sent.get(&peer.member.lease_id))
                    .and_then(|sent| sent.encapsulation.as_ref())
                    .map(|e| e.preshared_key.clone())
            } else {
                None
            };
            let Some(preshared_key) = preshared_key else {
                continue;
            };
            let sender = peer.member.lease_id;
            if newest
                .get(&sender)
                .is_none_or(|held| held.sequence < opened.sequence)
            {
                newest.insert(
                    sender,
                    PeerRecord {
                        sender_lease_id: sender,
                        sender_node: peer.provider.account,
                        signer: peer.provider.signer,
                        consumer: peer.inward.consumer,
                        network_tag: peer.inward.network_tag,
                        recipient_key: Key(peer.inward.recipient_key),
                        wg_public_key: Key(peer.inward.sender_key),
                        endpoint: opened.endpoint,
                        preshared_key,
                        sequence: opened.sequence,
                        deadline_block: opened.deadline_block,
                    },
                );
            }
        }
        newest.into_values().collect()
    }
}

impl<I, D, M> Inner<I, D, M>
where
    I: IdentityManager,
    D: PeerDirectory,
    M: PeerMailbox,
{
    /// One exchange for one lease, from one pass's view. What it finds is left
    /// for a later pass, which checks it against its own.
    async fn run(&self, turn: OwnedTurn, id: u64) {
        let peers = self.peers(&turn).await;
        self.send(&turn, id, &peers).await;
        let fetched = match self.mailbox.get(turn.lease_id).await {
            Ok(fetched) => fetched,
            Err(error) => {
                warn!(lease_id = turn.lease_id, %error, "cannot read peer records");
                return;
            }
        };
        let state = self.sent.lock().await;
        let records = self.read(&turn, &peers, &fetched, &state);
        if let Some(slot) = self.slots().get_mut(&turn.lease_id) {
            if slot.id == id {
                slot.records = records;
            }
        }
    }
}

impl<I, D, M> PeerRecords for MeshExchange<I, D, M>
where
    I: IdentityManager + 'static,
    D: PeerDirectory + 'static,
    M: PeerMailbox + 'static,
{
    async fn exchange(&self, turn: Turn<'_>) -> Arrived {
        let lease_id = turn.lease_id;
        let mut slots = self.inner.slots();
        let genesis = turn.head.genesis;
        if slots.get(&lease_id).is_some_and(|s| s.genesis != genesis) {
            if let Some(task) = slots.remove(&lease_id).and_then(|s| s.task) {
                task.abort();
            }
        }
        let slot = slots.entry(lease_id).or_insert_with(|| Slot {
            id: self.inner.next_slot.fetch_add(1, Ordering::Relaxed),
            genesis,
            asked: None,
            task: None,
            records: Vec::new(),
            preshared: BTreeMap::new(),
        });
        let arrived = Arrived {
            records: slot.records.clone(),
            preshared: slot
                .preshared
                .iter()
                .filter(|(peer, (key, _))| {
                    turn.members
                        .iter()
                        .any(|m| m.lease_id == **peer && m.wg_public_key.as_ref() == Some(key))
                })
                .map(|(peer, (_, preshared))| (*peer, preshared.clone()))
                .collect(),
        };
        // At most one in flight for a lease.
        let due = slot.asked.as_ref().is_none_or(|(at, own, key, members)| {
            at.elapsed() >= EXCHANGE_EVERY
                || *own != turn.slot
                || key != turn.public_key
                || members != turn.members
        });
        if due && slot.task.as_ref().is_none_or(JoinHandle::is_finished) {
            let members = turn.members.to_vec();
            slot.asked = Some((
                Instant::now(),
                turn.slot,
                turn.public_key.clone(),
                members.clone(),
            ));
            let owned = OwnedTurn {
                head: turn.head,
                lease_id,
                consumer: turn.consumer,
                network_tag: turn.network_tag,
                slot: turn.slot,
                public_key: turn.public_key.clone(),
                listen_port: turn.listen_port,
                members,
            };
            let inner = self.inner.clone();
            let id = slot.id;
            slot.task = Some(tokio::spawn(async move { inner.run(owned, id).await }));
        }
        arrived
    }

    async fn forget(&self, lease_id: u64) {
        let mut state = self.inner.sent.lock().await;
        if let Some(task) = self.inner.slots().remove(&lease_id).and_then(|s| s.task) {
            task.abort();
        }
        if state.leases.remove(&lease_id).is_some() {
            if let Err(error) = self.inner.save(&state) {
                warn!(lease_id, %error, "cannot save the mesh exchange state");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicBool;

    use agent_core::identity::Ed25519IdentityManager;

    use crate::hybridkem;

    /// (recipient, record).
    type Held = Arc<StdMutex<Vec<(u64, Vec<u8>)>>>;

    /// One directory and one mailbox for both ends of a pair.
    #[derive(Clone, Default)]
    struct World {
        providers: Arc<StdMutex<HashMap<u64, Provider>>>,
        held: Held,
        hanging: Arc<AtomicBool>,
        asked: Arc<AtomicU64>,
    }

    impl PeerDirectory for World {
        async fn provider(&self, _: BlockHash, lease_id: u64) -> Result<Option<Provider>, String> {
            Ok(self.providers.lock().unwrap().get(&lease_id).cloned())
        }
    }

    impl PeerMailbox for World {
        async fn put_all(&self, records: Vec<(u64, Vec<u8>)>) -> Vec<Result<(), String>> {
            let results = records.iter().map(|_| Ok(())).collect();
            self.held.lock().unwrap().extend(records);
            results
        }

        async fn get(&self, lease_id: u64) -> Result<Vec<Vec<u8>>, String> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            while self.hanging.load(Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            let held = self.held.lock().unwrap();
            Ok(held
                .iter()
                .filter(|(recipient, _)| *recipient == lease_id)
                .map(|(_, record)| record.clone())
                .collect())
        }
    }

    /// RA10 (#793): a peer record sealed to the encryption key this Agent replaced is still read, and a record
    /// sealed to a key it never held is refused.
    #[tokio::test]
    async fn a_record_sealed_before_a_key_rotation_is_read_with_the_replaced_key() {
        let dir = tempfile::tempdir().unwrap();
        let identity = Ed25519IdentityManager::generate(dir.path().join("identity.key")).unwrap();
        let sender: [u8; 32] = hex::decode(identity.get_public_key().await.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let direction = || Direction {
            genesis: [1; 32],
            consumer: [2; 32],
            network_tag: [3; 32],
            sender_lease_id: 1,
            recipient_lease_id: 2,
            sender_key: sender,
            recipient_key: [4; 32],
        };
        let (old_public, old_private) = hybridkem::generate_keypair().unwrap();
        let (_, new_private) = hybridkem::generate_keypair().unwrap();
        let (never_public, _) = hybridkem::generate_keypair().unwrap();
        let sealed_to_old =
            peer_record::seal(&identity, &direction(), 1, 500, &old_public, None, None)
                .await
                .unwrap();
        let sealed_to_never =
            peer_record::seal(&identity, &direction(), 1, 500, &never_public, None, None)
                .await
                .unwrap();
        let world = World::default();
        let exchange = MeshExchange::open(
            identity,
            new_private,
            world.clone(),
            world.clone(),
            None,
            address_rule(false),
            dir.path().join("exchange.json"),
        )
        .unwrap()
        .with_previous_keys(PreviousKeys::new(vec![old_private]));

        let (opened, _) = exchange
            .inner
            .open_under_any_key(&sealed_to_old, &direction(), &sender, 100)
            .expect("the replaced key opens the record");
        assert_eq!(opened.sequence, 1);
        assert!(
            exchange
                .inner
                .open_under_any_key(&sealed_to_never, &direction(), &sender, 100)
                .is_err(),
            "a key the Agent never held does not open it"
        );
    }

    type Tested = MeshExchange<Ed25519IdentityManager, World, World>;

    struct End {
        exchange: Tested,
        lease_id: u64,
        key: Key,
        dir: tempfile::TempDir,
    }

    async fn end(world: &World, lease_id: u64, address: &str) -> End {
        let dir = tempfile::tempdir().unwrap();
        let identity = Ed25519IdentityManager::generate(dir.path().join("identity.key")).unwrap();
        let signer: [u8; 32] = hex::decode(identity.get_public_key().await.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let provider = Provider {
            account: signer,
            signer,
            encryption_key: Some(public),
        };
        world.providers.lock().unwrap().insert(lease_id, provider);
        let exchange = MeshExchange::open(
            identity,
            private,
            world.clone(),
            world.clone(),
            Some(address.parse().unwrap()),
            address_rule(false),
            dir.path().join("exchange.json"),
        )
        .unwrap();
        End {
            exchange,
            lease_id,
            key: Key([lease_id as u8; 32]),
            dir,
        }
    }

    fn members(ends: &[&End]) -> Vec<Member> {
        ends.iter()
            .enumerate()
            .map(|(slot, end)| Member {
                lease_id: end.lease_id,
                slot: slot as u8,
                wg_public_key: Some(end.key.clone()),
                open: true,
                end_block: 10_000,
                signer: [0; 32],
            })
            .collect()
    }

    async fn pass(end: &End, members: &[Member], genesis: u8) -> Arrived {
        let own = members.iter().find(|m| m.lease_id == end.lease_id).unwrap();
        let turn = Turn {
            head: Head {
                hash: [0; 32],
                number: 100,
                finality_lag: 0,
                genesis: [genesis; 32],
            },
            lease_id: end.lease_id,
            consumer: [7; 32],
            network_tag: [8; 32],
            slot: own.slot,
            public_key: &end.key,
            listen_port: 51820,
            members,
        };
        end.exchange.exchange(turn).await
    }

    /// Waits for the exchange in flight.
    /// Waits for the exchange in flight, and lets the next pass start one as
    /// if `EXCHANGE_EVERY` had gone by.
    async fn settle(end: &End) {
        let task = end
            .exchange
            .inner
            .slots()
            .get_mut(&end.lease_id)
            .and_then(|slot| {
                slot.asked = None;
                slot.task.take()
            });
        if let Some(task) = task {
            task.await.unwrap();
        }
    }

    /// A pass follows every finalized head: the mailboxes are not asked at
    /// each one, only when the view changes or the period is over.
    #[tokio::test(start_paused = true)]
    async fn an_unchanged_view_is_exchanged_once_a_period() {
        let world = World::default();
        let low = end(&world, 1, "93.184.216.34").await;
        let high = end(&world, 2, "93.184.216.35").await;
        let mut members = members(&[&low, &high]);
        let started = |end: &End| {
            let mut slots = end.exchange.inner.slots();
            let task = slots.get_mut(&end.lease_id).and_then(|s| s.task.take());
            task
        };
        pass(&low, &members, 1).await;
        started(&low).expect("the first pass").await.unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        pass(&low, &members, 1).await;
        assert!(
            started(&low).is_none(),
            "the same view, three seconds later"
        );
        tokio::time::advance(EXCHANGE_EVERY).await;
        pass(&low, &members, 1).await;
        started(&low).expect("a period later").await.unwrap();
        members[1].end_block += 1;
        pass(&low, &members, 1).await;
        started(&low).expect("a changed view").await.unwrap();
    }

    #[tokio::test]
    async fn two_ends_learn_each_others_address_and_one_preshared_key() {
        let world = World::default();
        let low = end(&world, 1, "93.184.216.34").await;
        let high = end(&world, 2, "93.184.216.35").await;
        let members = members(&[&low, &high]);
        // Nothing has arrived when the first pass asks.
        assert!(pass(&low, &members, 1).await.records.is_empty());
        settle(&low).await;
        pass(&high, &members, 1).await;
        settle(&high).await;
        pass(&low, &members, 1).await;
        settle(&low).await;

        let at_low = pass(&low, &members, 1).await;
        let at_high = pass(&high, &members, 1).await;
        assert_eq!(at_low.records.len(), 1);
        assert_eq!(at_high.records.len(), 1);
        assert_eq!(
            at_high.records[0].endpoint,
            Some("93.184.216.34:51820".parse().unwrap())
        );
        // The lower slot's own, and what the higher one decapsulated.
        assert!(at_low.preshared[&2] == at_high.records[0].preshared_key);
        assert!(at_low.records[0].preshared_key == at_high.records[0].preshared_key);
        assert_eq!(at_low.records[0].recipient_key, low.key);

        // The peer replaced its mesh key: the pre-shared key made for the old
        // one is not handed out again.
        let mut replaced = members.clone();
        replaced[1].wg_public_key = Some(Key([9; 32]));
        assert!(pass(&low, &replaced, 1).await.preshared.is_empty());
    }

    #[tokio::test]
    async fn a_hanging_mailbox_holds_up_no_pass_and_no_leave() {
        let world = World::default();
        let low = end(&world, 1, "93.184.216.34").await;
        let high = end(&world, 2, "93.184.216.35").await;
        let members = members(&[&low, &high]);
        world.hanging.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            pass(&low, &members, 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(world.asked.load(Ordering::SeqCst), 1);
        // The lease leaves while that exchange is still waiting.
        low.exchange.forget(1).await;
        world.hanging.store(false, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let state = low.exchange.inner.sent.lock().await;
        assert!(state.leases.is_empty());
        assert!(low.exchange.inner.slots().is_empty());
    }

    #[tokio::test]
    async fn what_waited_from_another_chain_is_not_handed_out() {
        let world = World::default();
        let low = end(&world, 1, "93.184.216.34").await;
        let high = end(&world, 2, "93.184.216.35").await;
        let members = members(&[&low, &high]);
        pass(&high, &members, 1).await;
        settle(&high).await;
        pass(&low, &members, 1).await;
        settle(&low).await;
        assert!(!pass(&low, &members, 1).await.records.is_empty());
        settle(&low).await;
        let arrived = pass(&low, &members, 2).await;
        assert!(arrived.records.is_empty() && arrived.preshared.is_empty());
        settle(&low).await;
    }

    #[tokio::test]
    async fn another_chain_and_a_new_signing_key_start_again() {
        let world = World::default();
        let low = end(&world, 1, "93.184.216.34").await;
        let high = end(&world, 2, "93.184.216.35").await;
        let members = members(&[&low, &high]);
        let sent = |world: &World| world.held.lock().unwrap().len();
        pass(&low, &members, 1).await;
        settle(&low).await;
        pass(&low, &members, 1).await;
        settle(&low).await;
        assert_eq!(sent(&world), 1);

        // Another signing key: sent again at once.
        let rotated = Ed25519IdentityManager::generate(low.dir.path().join("next.key")).unwrap();
        let exchange = MeshExchange::open(
            rotated,
            hybridkem::generate_keypair().unwrap().1,
            world.clone(),
            world.clone(),
            Some("93.184.216.34".parse().unwrap()),
            address_rule(false),
            low.dir.path().join("exchange.json"),
        )
        .unwrap();
        let low = End { exchange, ..low };
        pass(&low, &members, 1).await;
        settle(&low).await;
        assert_eq!(sent(&world), 2);

        pass(&low, &members, 2).await;
        settle(&low).await;
        assert_eq!(sent(&world), 3);
        assert_eq!(low.exchange.inner.sent.lock().await.genesis, [2; 32]);
    }

    #[test]
    fn only_public_addresses_unless_a_dev_network_is_declared() {
        let refused = |dev, text: &str| address_rule(dev)(text.parse().unwrap()).is_some();
        for text in [
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "240.0.0.1",
            "255.255.255.255",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(refused(false, text), "{text}");
        }
        for text in [
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "255.255.255.255",
            "0.1.2.3",
        ] {
            assert!(refused(false, text) && refused(true, text), "{text}");
        }
        assert!(refused(false, "169.254.0.1") && refused(true, "169.254.0.1"));
        assert!(!refused(true, "10.0.0.1"));
        assert!(!refused(false, "93.184.216.34"));
    }
}
