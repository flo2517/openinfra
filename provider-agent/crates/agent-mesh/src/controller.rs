//! ADR-065 §6: the Agent's loop body. It reads finalized membership, keeps one
//! key per meshed lease and publishes its public half, turns the network's
//! member list and the peer records received into a peer set, and has the
//! helper apply it. Nothing calls it unless the mesh is enabled.
//!
//! The chain, the peer records and the helper are traits: the chain adapter
//! needs `pallet-mesh` in the runtime, and records need the mailbox operations
//! of ADR-065 slice 2.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::hash::Hash;
use std::io::{self, Read};
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::dial::Dialer;
use crate::keys::{public_of, KeyStore};
use crate::private_file;
use crate::private_file::require_private;
use crate::protocol::{Handshake, HelperClient, Peer, Request};
use crate::reconcile::{
    desired, reachable, Desired, Member, PeerRecord, PeerState, Recipient, RecordBook, View,
    UNREACHABLE_AFTER_SECS,
};
use crate::secret::Key;

/// ADR-044's `MaxFinalityLag`, in blocks.
pub const MAX_FINALITY_LAG: u64 = 20;
/// The runtime's slot: twice its `MinimumPeriod`. A test below holds it to
/// the runtime's source.
pub const BLOCK_TIME: Duration = Duration::from_secs(3);
const UNREACHABLE_AFTER: Duration = Duration::from_secs(UNREACHABLE_AFTER_SECS);
/// What a pass waits for the chain. A head finalized during a pass waits for
/// it and then has its own, so twice this is within the 10 s in which ADR-065
/// §6 has a revoked peer removed.
pub const READ_LIMIT: Duration = Duration::from_secs(4);
/// Blocks before a key that has not shown up on-chain is submitted again.
const REPUBLISH_AFTER: u64 = 20;
const STATE_FILE: &str = "state.json";

pub type AccountId = [u8; 32];
pub type NetworkTag = [u8; 32];
pub type BlockHash = [u8; 32];

/// The finalized head a pass reads at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub hash: BlockHash,
    pub number: u64,
    /// How many blocks old it is.
    pub finality_lag: u64,
    /// The chain this is: what was kept from another is forgotten.
    pub genesis: BlockHash,
}

/// `pallet-mesh::Memberships`, without the deposit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub consumer: AccountId,
    pub network_tag: NetworkTag,
    pub slot: u8,
    pub wg_public_key: Option<Key>,
}

/// What of a lease decides whether it can be a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseState {
    /// Created or Active.
    pub open: bool,
    pub end_block: u64,
    /// The key the lease's provider signs with now.
    pub signer: [u8; 32],
}

/// The finalized chain, as far as the mesh reads and writes it (ADR-065 §8).
pub trait MeshChain: Send + Sync {
    fn head(&self) -> impl Future<Output = Result<Head, String>> + Send;
    fn membership(
        &self,
        at: BlockHash,
        lease_id: u64,
    ) -> impl Future<Output = Result<Option<Membership>, String>> + Send;
    /// `pallet-mesh::Networks`: the index is the slot.
    fn slots(
        &self,
        at: BlockHash,
        consumer: AccountId,
        network_tag: NetworkTag,
    ) -> impl Future<Output = Result<Vec<Option<u64>>, String>> + Send;
    fn lease(
        &self,
        at: BlockHash,
        lease_id: u64,
    ) -> impl Future<Output = Result<Option<LeaseState>, String>> + Send;
    /// Submits `publish_mesh_key`. The key counts once finalized state shows it.
    fn publish_mesh_key(
        &self,
        lease_id: u64,
        public_key: Key,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// One lease's turn at exchanging records, with the network as finalized.
#[derive(Debug, Clone, Copy)]
pub struct Turn<'a> {
    pub head: Head,
    pub lease_id: u64,
    pub consumer: AccountId,
    pub network_tag: NetworkTag,
    pub slot: u8,
    /// The key on the interface, which finalized state shows.
    pub public_key: &'a Key,
    pub listen_port: u16,
    /// The network's members, this lease included.
    pub members: &'a [Member],
}

/// The peer record exchange (ADR-065 §3).
pub trait PeerRecords: Send + Sync {
    /// Hands the exchange this pass's view and takes what has arrived. It
    /// does not wait on the network: a pass is never held up by a mailbox.
    fn exchange(&self, turn: Turn<'_>) -> impl Future<Output = Arrived> + Send;
    /// Drops what was kept to send on behalf of a lease that left the mesh.
    fn forget(&self, lease_id: u64) -> impl Future<Output = ()> + Send;
}

/// What an exchange has for a lease: the records received, verified and
/// decrypted, and the current pre-shared keys this end makes.
#[derive(Debug, Default, Clone)]
pub struct Arrived {
    pub records: Vec<PeerRecord>,
    pub preshared: BTreeMap<u64, Key>,
}

/// The privileged helper.
pub trait MeshHelper: Send + Sync {
    fn call(&self, request: Request)
        -> impl Future<Output = Result<Vec<Handshake>, String>> + Send;
}

impl MeshHelper for HelperClient {
    async fn call(&self, request: Request) -> Result<Vec<Handshake>, String> {
        HelperClient::call(self, &request)
            .await
            .map_err(|error| error.to_string())
    }
}

/// A workload running on this provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLease {
    pub lease_id: u64,
    pub container_id: String,
    /// The consumer whose signed spec (ADR-045 v2) the Agent deployed this
    /// workload from. A custodial spec has none and is never meshed
    /// (ADR-065 §1).
    pub tenant: Option<AccountId>,
    /// What the executor decided about this container for the mesh (ADR-058 Amendment 6, point 6).
    pub role: MeshRole,
}

/// The executor's decision for a container. Only `Workload` and a ready `DatabaseServer` are attached; a database
/// helper (init, backup, probe) never is, and a server is not attached before its first start is complete or
/// when its tenant subnet overlaps the mesh range. The executor sets `ready`; this module only obeys it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeshRole {
    /// Not known to be an ordinary workload: never attached.
    #[default]
    Unknown,
    Workload,
    DatabaseServer {
        ready: bool,
    },
    DatabaseHelper,
}

/// The two clocks of a pass.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    pub monotonic: Instant,
    pub unix: u64,
}

/// Whether traffic can reach a peer (ADR-065 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// A handshake within the last 3 minutes. Never said without one.
    Connected,
    /// No handshake yet, and not 3 minutes since the peer was first listed.
    Waiting,
    /// No handshake for 3 minutes, whatever the reason ([`PeerState`]).
    Unreachable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerReport {
    pub lease_id: u64,
    pub state: PeerState,
    pub link: Link,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// In no network, or ended: nothing is configured.
    NotMeshed,
    /// Its spec was not signed by the tenant whose network the lease is in.
    Refused,
    /// The chain view is too old: the interface stays, without peers.
    Stale,
    Meshed {
        /// Finalized state shows the lease's current key.
        published: bool,
        peers: Vec<PeerReport>,
    },
    /// Why the pass could not do its work for this lease.
    Failed(String),
}

/// What survives a restart for one lease, next to its key.
#[derive(Debug, Default, Serialize, Deserialize)]
struct LeaseRecord {
    container_id: String,
    /// Where the interface was put, until it is detached.
    attached: Option<(NetworkTag, u8)>,
    port: Option<u16>,
    /// The chain the records below come from.
    genesis: BlockHash,
    /// Holds pre-shared keys: the state file is private like a key file.
    book: RecordBook,
}

pub struct Controller<C, R, H> {
    chain: Arc<C>,
    records: R,
    helper: H,
    /// The chain of the last head read.
    genesis: BlockHash,
    keys: KeyStore,
    directory: PathBuf,
    ports: RangeInclusive<u16>,
    refuse_endpoint: fn(IpAddr) -> Option<&'static str>,
    state: BTreeMap<u64, LeaseRecord>,
    /// The state file as last written.
    saved: Zeroizing<Vec<u8>>,
    /// When each lease's chain reads last all succeeded.
    read_at: HashMap<u64, Instant>,
    /// The key submitted for a lease, and at which block.
    submitted: HashMap<u64, (Key, u64)>,
    /// What bounds the handshakes sent to addresses that do not answer.
    dialer: Dialer,
    /// The handshakes the helper last reported, by lease.
    handshakes: HashMap<u64, Vec<Handshake>>,
    /// By lease: the peer set the helper last took.
    applied: HashMap<u64, Vec<Peer>>,
    /// By lease and peer: the last handshake, or else when the peer was first
    /// listed.
    heard: BTreeMap<(u64, u64), Instant>,
}

/// How long past its record's deadline an address is still dialled at all:
/// 24 hours.
const OLD_ADDRESS_BLOCKS: u64 = 24 * 3_600 / BLOCK_TIME.as_secs();

/// What a lease's pass read: the head, and, when the lease is in a network,
/// its membership, whether it is over, and the network's members.
type Seen = (Head, Option<(Membership, bool, Vec<Member>)>);

/// A view that could not be read whole, and what the reads that did answer
/// rule out: a peer the chain is known to have revoked does not wait for them.
#[derive(Debug, Default)]
struct Unread {
    error: String,
    /// The lease's membership, when it was read.
    own: Option<Membership>,
    ruled: Ruled,
}

#[derive(Debug, Default)]
struct Ruled {
    /// Every peer: the lease itself is over, or the view is too old.
    all: bool,
    /// The network's slots, when they were read.
    slots: Option<Vec<Option<u64>>>,
    /// By slot: the only key its occupant may still have, or none.
    keys: BTreeMap<u8, Option<Key>>,
}

impl Ruled {
    fn allows(&self, peer: &Peer) -> bool {
        let occupied = |slots: &Vec<Option<u64>>| {
            slots
                .get(usize::from(peer.slot))
                .is_some_and(Option::is_some)
        };
        !self.all
            && self.slots.as_ref().is_none_or(occupied)
            && (self.keys.get(&peer.slot)).is_none_or(|key| key.as_ref() == Some(&peer.public_key))
    }
}

/// `read`, unless the pass's time for the chain is over.
async fn within<T>(
    deadline: tokio::time::Instant,
    read: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or_else(|_| Err("the chain source is too slow".into()))
}

/// The answers of one pass, by what was asked.
type Asked<K, V> = Mutex<HashMap<K, Arc<OnceCell<Result<V, String>>>>>;

async fn once<K: Eq + Hash, V: Clone>(
    asked: &Asked<K, V>,
    key: K,
    read: impl Future<Output = Result<V, String>>,
) -> Result<V, String> {
    let cell = asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(key)
        .or_default()
        .clone();
    cell.get_or_init(|| read).await.clone()
}

/// One pass's reads of the chain: each value is asked for once, however many
/// leases want it. A provider with several leases in a full network would
/// otherwise read the whole network for each, and not finish within
/// [`READ_LIMIT`].
struct PassReads<C> {
    chain: Arc<C>,
    memberships: Asked<u64, Option<Membership>>,
    leases: Asked<u64, Option<LeaseState>>,
    slots: Asked<(AccountId, NetworkTag), Vec<Option<u64>>>,
}

impl<C> PassReads<C> {
    fn new(chain: Arc<C>) -> Self {
        Self {
            chain,
            memberships: Asked::default(),
            leases: Asked::default(),
            slots: Asked::default(),
        }
    }
}

impl<C: MeshChain> MeshChain for PassReads<C> {
    /// Never kept: it is looked at again after the reads.
    async fn head(&self) -> Result<Head, String> {
        self.chain.head().await
    }

    async fn membership(&self, at: BlockHash, id: u64) -> Result<Option<Membership>, String> {
        once(&self.memberships, id, self.chain.membership(at, id)).await
    }

    async fn slots(
        &self,
        at: BlockHash,
        consumer: AccountId,
        network_tag: NetworkTag,
    ) -> Result<Vec<Option<u64>>, String> {
        let read = self.chain.slots(at, consumer, network_tag);
        once(&self.slots, (consumer, network_tag), read).await
    }

    async fn lease(&self, at: BlockHash, id: u64) -> Result<Option<LeaseState>, String> {
        once(&self.leases, id, self.chain.lease(at, id)).await
    }

    async fn publish_mesh_key(&self, lease_id: u64, public_key: Key) -> Result<(), String> {
        self.chain.publish_mesh_key(lease_id, public_key).await
    }
}

/// Reads what a lease's pass needs. Each read is at the source's head of the
/// moment: that is looked at again, so that a source that went back gives no
/// view. What a part view rules out needs no such look: it only takes away.
async fn view<C: MeshChain>(
    chain: &C,
    head: Head,
    lease_id: u64,
    deadline: tokio::time::Instant,
) -> Result<Seen, Box<Unread>> {
    let read = network(chain, head, lease_id, deadline).await?;
    within(deadline, chain.head())
        .await
        .map_err(|error| Unread {
            error,
            ..Unread::default()
        })?;
    Ok(read)
}

/// The members are read side by side: a full network takes no more round trips
/// than a small one. Each read has the pass's deadline to itself, so that what
/// answered is not lost with what did not.
async fn network<C: MeshChain>(
    chain: &C,
    head: Head,
    lease_id: u64,
    deadline: tokio::time::Instant,
) -> Result<Seen, Box<Unread>> {
    let at = head.hash;
    let now = head.number.saturating_add(head.finality_lag);
    let own = within(deadline, chain.membership(at, lease_id))
        .await
        .map_err(|error| Unread {
            error,
            ..Unread::default()
        })?;
    let Some(own) = own else {
        return Ok((head, None));
    };
    let (state, slots) = tokio::join!(
        within(deadline, chain.lease(at, lease_id)),
        within(deadline, chain.slots(at, own.consumer, own.network_tag))
    );
    let over = |state: &Option<LeaseState>| !state.is_some_and(|l| l.open && now < l.end_block);
    let mut ruled = Ruled {
        all: head.finality_lag > MAX_FINALITY_LAG || state.as_ref().is_ok_and(over),
        slots: slots.as_ref().ok().cloned(),
        keys: BTreeMap::new(),
    };
    let (state, slots) = match (state, slots) {
        (Ok(state), Ok(slots)) => (state, slots),
        (Err(error), _) | (_, Err(error)) => {
            return Err(Box::new(Unread {
                error,
                own: Some(own),
                ruled,
            }))
        }
    };
    let ended = !state.is_some_and(|l| l.open);
    let listed = slots.into_iter().enumerate();
    let listed = listed.filter_map(|(slot, occupant)| Some((u8::try_from(slot).ok()?, occupant?)));
    let own_network = &own;
    let members = join_all(listed.map(|(slot, occupant)| async move {
        let (membership, state) = tokio::join!(
            within(deadline, chain.membership(at, occupant)),
            within(deadline, chain.lease(at, occupant))
        );
        // Only what the membership itself confirms.
        let confirmed = |membership: &Membership| {
            membership.consumer == own_network.consumer
                && membership.network_tag == own_network.network_tag
                && membership.slot == slot
        };
        // What either answer alone already refuses.
        let gone = membership
            .as_ref()
            .is_ok_and(|m| !m.as_ref().is_some_and(confirmed))
            || state.as_ref().is_ok_and(over);
        let key = match &membership {
            _ if gone => Some(None),
            Ok(Some(membership)) => Some(membership.wg_public_key.clone()),
            _ => None,
        };
        let member = match (membership, state) {
            (Ok(Some(membership)), Ok(Some(state))) if confirmed(&membership) => Ok(Some(Member {
                lease_id: occupant,
                slot,
                wg_public_key: membership.wg_public_key,
                open: state.open,
                end_block: state.end_block,
                signer: state.signer,
            })),
            (Ok(_), Ok(_)) => Ok(None),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        (slot, key, member)
    }))
    .await;
    let mut read = Vec::new();
    let mut failure = None;
    for (slot, key, member) in members {
        if let Some(key) = key {
            ruled.keys.insert(slot, key);
        }
        match member {
            Ok(member) => read.extend(member),
            Err(error) => failure = Some(error),
        }
    }
    match failure {
        Some(error) => Err(Box::new(Unread {
            error,
            own: Some(own),
            ruled,
        })),
        None => Ok((head, Some((own, ended, read)))),
    }
}

/// What to say of one peer, keeping `since` at its last handshake.
fn link(handshake: Option<&Handshake>, since: &mut Instant, now: Now) -> Link {
    if let Some(at) = handshake.and_then(|h| h.at) {
        let age = Duration::from_secs(now.unix.saturating_sub(at));
        if let Some(last) = now.monotonic.checked_sub(age) {
            *since = last;
        }
    }
    if reachable(handshake, now.unix) {
        Link::Connected
    } else if now.monotonic.saturating_duration_since(*since) > UNREACHABLE_AFTER {
        Link::Unreachable
    } else {
        Link::Waiting
    }
}

/// Leaves each peer's address only where the interface should be sending
/// handshakes to it: a connected peer keeps what WireGuard learned, and one
/// that does not answer is rationed.
fn ration(
    dialer: &mut Dialer,
    book: &RecordBook,
    members: &[Member],
    last: &[Handshake],
    peers: &mut [Peer],
    block: u64,
    now: Now,
) {
    for peer in peers {
        let handshake = last.iter().find(|h| h.public_key == peer.public_key);
        if reachable(handshake, now.unix) {
            let heard = handshake.and_then(|h| h.endpoint).map(|e| e.ip());
            if let (Some(heard), Some(announced)) = (heard, peer.endpoint) {
                if heard.to_canonical() == announced.ip().to_canonical() {
                    dialer.answered(announced.ip());
                }
            }
            peer.endpoint = None;
            continue;
        }
        let record = members
            .iter()
            .find(|m| m.slot == peer.slot)
            .and_then(|m| book.record(m.lease_id));
        let old = record.is_some_and(|r| r.deadline_block <= block);
        let dial = match (record, peer.endpoint) {
            (Some(record), Some(endpoint)) if old => {
                block <= record.deadline_block.saturating_add(OLD_ADDRESS_BLOCKS)
                    && dialer.may_dial_old(endpoint.ip(), now.monotonic)
            }
            (Some(record), Some(endpoint)) => {
                dialer.may_dial(record.sender_node, endpoint.ip(), now.monotonic)
            }
            _ => false,
        };
        if !dial {
            peer.endpoint = None;
            // Past the deadline WireGuard keeps an address of its own, learned
            // from a handshake; only the record's is taken away.
            let learned = handshake.and_then(|h| h.endpoint).map(|e| e.ip());
            let recorded = record.and_then(|r| r.endpoint).map(|e| e.ip());
            peer.forget_endpoint = !old || learned.is_none() || learned == recorded;
        }
    }
}

impl<C: MeshChain + 'static, R: PeerRecords, H: MeshHelper> Controller<C, R, H> {
    /// `refuse_endpoint` is the Agent's rule for addresses it will not dial.
    pub fn open(
        chain: C,
        records: R,
        helper: H,
        directory: impl Into<PathBuf>,
        ports: RangeInclusive<u16>,
        refuse_endpoint: fn(IpAddr) -> Option<&'static str>,
    ) -> io::Result<Self> {
        let directory = directory.into();
        let keys = KeyStore::open(&directory)?;
        // It holds pre-shared keys: read only as private as the key files.
        let state: BTreeMap<u64, LeaseRecord> = match fs::File::open(directory.join(STATE_FILE)) {
            Ok(mut file) => {
                require_private(&file.metadata()?, "mesh state file")?;
                let mut bytes = Zeroizing::new(Vec::new());
                file.read_to_end(&mut bytes)?;
                serde_json::from_slice(&bytes)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mesh state file"))?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
        let mut dialer = Dialer::default();
        let now = Instant::now();
        for record in state.values() {
            for (node, address) in record.book.addresses() {
                if let Some(address) = address {
                    dialer.announced(node, address, now);
                }
            }
        }
        Ok(Self {
            chain: Arc::new(chain),
            records,
            helper,
            genesis: [0; 32],
            keys,
            directory,
            ports,
            refuse_endpoint,
            state,
            saved: Zeroizing::default(),
            read_at: HashMap::new(),
            submitted: HashMap::new(),
            dialer,
            handshakes: HashMap::new(),
            applied: HashMap::new(),
            heard: BTreeMap::new(),
        })
    }

    /// Starts replacing a lease's key: the new one is published, and takes
    /// over once finalized state shows it.
    pub fn rotate(&mut self, lease_id: u64) -> io::Result<()> {
        self.keys.stage(lease_id).map(drop)
    }

    /// One pass over every workload the Agent runs. A lease the controller
    /// knows that is not listed is taken out of the mesh.
    pub async fn reconcile(&mut self, leases: &[LocalLease], now: Now) -> BTreeMap<u64, Report> {
        let listed: BTreeSet<u64> = leases.iter().map(|l| l.lease_id).collect();
        // A container named by another lease of another tenant, or by one whose tenant is not known, is
        // never attached. The same lease listed twice names the same tenant, so it is not contested.
        let contested: BTreeSet<u64> = leases
            .iter()
            .filter(|lease| {
                leases.iter().any(|other| {
                    other.lease_id != lease.lease_id
                        && other.container_id == lease.container_id
                        && (lease.tenant.is_none() || other.tenant != lease.tenant)
                }) || self.state.iter().any(|(id, record)| {
                    *id != lease.lease_id
                        && !listed.contains(id)
                        && record.container_id == lease.container_id
                })
            })
            .map(|lease| lease.lease_id)
            .collect();
        let mut gone: BTreeSet<u64> = self.state.keys().copied().collect();
        gone.extend(self.keys.leases().unwrap_or_default());
        let mut reports = BTreeMap::new();
        for lease_id in gone.difference(&listed) {
            if let Err(error) = self.leave(*lease_id, true).await {
                reports.insert(*lease_id, Report::Failed(error));
            }
        }
        self.dialer.prune(now.monotonic);
        let deadline = tokio::time::Instant::now() + READ_LIMIT;
        let head = within(deadline, self.chain.head()).await;
        if let Ok(head) = &head {
            self.on_chain_of(head.genesis);
        }
        // Every lease is read at once, and each is applied as soon as it is
        // read: a slow read holds up no other lease's removals. A lease with
        // no tenant is not read.
        let reads = Arc::new(PassReads::new(Arc::clone(&self.chain)));
        let mut views = JoinSet::new();
        for (index, lease) in leases.iter().enumerate() {
            let view = match (lease.tenant, &head) {
                (None, _) => None,
                (Some(_), Ok(head)) => {
                    let (reads, head) = (Arc::clone(&reads), *head);
                    let lease_id = lease.lease_id;
                    views.spawn(async move {
                        (index, view(reads.as_ref(), head, lease_id, deadline).await)
                    });
                    continue;
                }
                (Some(_), Err(error)) => Some(Err(Box::new(Unread {
                    error: error.clone(),
                    ..Unread::default()
                }))),
            };
            let report = self
                .one(
                    lease,
                    head.as_ref().ok(),
                    view,
                    now,
                    contested.contains(&lease.lease_id),
                )
                .await;
            reports.insert(lease.lease_id, report.unwrap_or_else(Report::Failed));
        }
        while let Some(done) = views.join_next().await {
            // Nothing aborts a read: it ends, or it panicked.
            let (index, view) =
                done.unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()));
            let lease = &leases[index];
            let report = self
                .one(
                    lease,
                    head.as_ref().ok(),
                    Some(view),
                    now,
                    contested.contains(&lease.lease_id),
                )
                .await;
            reports.insert(lease.lease_id, report.unwrap_or_else(Report::Failed));
        }
        if let Err(error) = self.save() {
            tracing::warn!(%error, "cannot save the mesh state");
        }
        reports
    }

    /// Records and sequences are not verified again once stored, so what was
    /// kept from another chain is forgotten.
    fn on_chain_of(&mut self, genesis: BlockHash) {
        for record in self.state.values_mut() {
            if record.genesis != genesis {
                record.genesis = genesis;
                record.book = RecordBook::default();
            }
        }
        self.genesis = genesis;
    }

    /// `view` is what was read for the lease, or `None` when it has no tenant.
    async fn one(
        &mut self,
        lease: &LocalLease,
        head: Option<&Head>,
        view: Option<Result<Seen, Box<Unread>>>,
        now: Now,
        contested: bool,
    ) -> Result<Report, String> {
        let lease_id = lease.lease_id;
        let Some(view) = view else {
            self.leave(lease_id, false).await?;
            return Ok(Report::Refused);
        };
        let (head, found) = match view {
            Ok(read) => read,
            Err(unread) => {
                // A short outage keeps the tunnels; a longer one, or none
                // ever read since the start, drops every peer.
                if !self.applied_recently(lease_id, now) {
                    self.drop_peers(lease_id).await?;
                } else if head.is_some() {
                    self.cut(lease, &unread).await;
                }
                return Err(format!("cannot read the chain: {}", unread.error));
            }
        };
        let report = self
            .apply(lease, head, found.as_ref(), now, contested)
            .await;
        match &report {
            Ok(Report::Meshed { .. }) => {
                self.read_at.insert(lease_id, now.monotonic);
            }
            Err(_) => self.withdraw(lease_id, head, found.as_ref(), now).await,
            Ok(_) => {}
        }
        report
    }

    /// Whether a pass put the chain's view on the interface not long ago.
    fn applied_recently(&self, lease_id: u64, now: Now) -> bool {
        let grace = BLOCK_TIME * MAX_FINALITY_LAG as u32;
        self.read_at
            .get(&lease_id)
            .is_some_and(|at| now.monotonic.duration_since(*at) <= grace)
    }

    /// After a view read in part: takes off the peers that what did answer
    /// rules out. Nothing is added or dialled.
    async fn cut(&mut self, lease: &LocalLease, unread: &Unread) {
        let lease_id = lease.lease_id;
        // The lease is no longer where its interface was made for.
        let moved = unread.own.as_ref().is_some_and(|own| {
            lease.tenant != Some(own.consumer)
                || self
                    .state
                    .get(&lease_id)
                    .and_then(|r| r.attached)
                    .is_some_and(|at| at != (own.network_tag, own.slot))
        });
        let Some(applied) = self.applied.get(&lease_id) else {
            return;
        };
        let kept: Vec<Peer> = applied
            .iter()
            .filter(|peer| !moved && unread.ruled.allows(peer))
            .map(|peer| Peer {
                endpoint: None,
                forget_endpoint: false,
                ..peer.clone()
            })
            .collect();
        if kept.len() < applied.len() && self.set_peers(lease_id, kept).await.is_err() {
            self.drop_all(lease_id).await;
        }
    }

    /// After a pass that read the chain and then failed: a peer the chain no
    /// longer allows comes off at once, and past the limit every peer does.
    /// Nothing is added or dialled.
    async fn withdraw(
        &mut self,
        lease_id: u64,
        head: Head,
        found: Option<&(Membership, bool, Vec<Member>)>,
        now: Now,
    ) {
        let recent = self.applied_recently(lease_id, now);
        let mut kept = Vec::new();
        if let (true, Some((membership, false, members)), Some(record)) =
            (recent, found, self.state.get(&lease_id))
        {
            if record.attached == Some((membership.network_tag, membership.slot)) {
                let own = self
                    .keys
                    .private_key(lease_id)
                    .ok()
                    .map(|private| Recipient {
                        consumer: membership.consumer,
                        network_tag: membership.network_tag,
                        public_key: public_of(&private),
                    });
                let Some(own) = own else {
                    return self.drop_all(lease_id).await;
                };
                let view = View {
                    own_lease_id: lease_id,
                    finalized_block: head.number,
                    finality_lag: head.finality_lag,
                    max_finality_lag: MAX_FINALITY_LAG,
                    own: &own,
                    preshared: &BTreeMap::new(),
                    members,
                };
                if let Desired::Peers { peers, .. } = desired(&view, &record.book) {
                    let allowed = |old: &&Peer| {
                        peers
                            .iter()
                            .any(|p| p.public_key == old.public_key && p.slot == old.slot)
                    };
                    let applied = self.applied.get(&lease_id).into_iter().flatten();
                    kept = applied
                        .filter(allowed)
                        .map(|old| Peer {
                            endpoint: None,
                            forget_endpoint: false,
                            ..old.clone()
                        })
                        .collect();
                }
            }
        }
        if kept.is_empty() || self.set_peers(lease_id, kept).await.is_err() {
            self.drop_all(lease_id).await;
        }
    }

    async fn drop_all(&mut self, lease_id: u64) {
        if let Err(error) = self.drop_peers(lease_id).await {
            tracing::warn!(lease_id, %error, "cannot take the peers off");
        }
    }

    /// The part of a pass that follows a chain read.
    async fn apply(
        &mut self,
        lease: &LocalLease,
        head: Head,
        found: Option<&(Membership, bool, Vec<Member>)>,
        now: Now,
        contested: bool,
    ) -> Result<Report, String> {
        let lease_id = lease.lease_id;
        let Some((membership, ended, members)) = found else {
            self.leave(lease_id, false).await?;
            return Ok(Report::NotMeshed);
        };
        // Another tenant's lease names this container, or the owner is unclear: nothing is attached to it.
        if contested {
            self.leave(lease_id, false).await?;
            return Ok(Report::Refused);
        }
        // The network is the tenant's: a workload deployed for another, or
        // kept from another chain, does not go into it.
        if lease.tenant != Some(membership.consumer) {
            self.leave(lease_id, false).await?;
            return Ok(Report::Refused);
        }
        // A database's helper containers never join the mesh, and its server only once the executor says it is ready.
        if matches!(
            lease.role,
            MeshRole::Unknown
                | MeshRole::DatabaseHelper
                | MeshRole::DatabaseServer { ready: false }
        ) {
            self.leave(lease_id, false).await?;
            return Ok(Report::Refused);
        }
        let open = members.iter().any(|m| {
            m.lease_id == lease_id
                && m.open
                && head.number.saturating_add(head.finality_lag) < m.end_block
        });
        if *ended || !open {
            self.leave(lease_id, true).await?;
            return Ok(Report::NotMeshed);
        }

        // Moved to another network or slot: the old interface and key go.
        let place = (membership.network_tag, membership.slot);
        let moved = self
            .state
            .get(&lease_id)
            .and_then(|r| r.attached)
            .is_some_and(|attached| attached != place);
        if moved {
            self.leave(lease_id, false).await?;
        }

        // A new container: whatever the old one had is taken away.
        let replaced = self
            .state
            .get(&lease_id)
            .is_some_and(|r| r.attached.is_some() && r.container_id != lease.container_id);
        if replaced {
            self.detach(lease_id).await?;
        }

        let stale = head.finality_lag > MAX_FINALITY_LAG;
        let (private, published) = self
            .key(
                lease_id,
                membership.wg_public_key.as_ref(),
                members,
                head,
                stale,
            )
            .await?;
        let port = self.port(lease_id)?;
        let genesis = self.genesis;
        let record = self.state.entry(lease_id).or_default();
        record.genesis = genesis;
        record.container_id = lease.container_id.clone();
        // Saved before the call, so that a half-done attach is detached even
        // after a crash.
        record.attached = Some(place);
        self.save()
            .map_err(|error| format!("mesh state: {error}"))?;
        let public_key = public_of(&private);
        self.helper
            .call(Request::Attach {
                lease_id,
                container_id: lease.container_id.clone(),
                slot: membership.slot,
                listen_port: port,
                private_key: private,
            })
            .await?;

        let own = Recipient {
            consumer: membership.consumer,
            network_tag: membership.network_tag,
            public_key: public_key.clone(),
        };
        // Peers would refuse a record under a key the chain does not show.
        let arrived = if published && !stale {
            let turn = Turn {
                head,
                lease_id,
                consumer: membership.consumer,
                network_tag: membership.network_tag,
                slot: membership.slot,
                public_key: &public_key,
                listen_port: port,
                members,
            };
            self.records.exchange(turn).await
        } else {
            Arrived::default()
        };
        for received in arrived.records {
            let sender = members
                .iter()
                .find(|m| m.lease_id == received.sender_lease_id);
            let record = self.state.entry(lease_id).or_default();
            if let Some(sender) = sender {
                let announced = received.endpoint.map(|e| (received.sender_node, e.ip()));
                // A refusal is normal: the same record is offered every pass.
                match record
                    .book
                    .accept(received, sender, &own, head.number, self.refuse_endpoint)
                {
                    Ok(()) => {
                        if let Some((node, address)) = announced {
                            self.dialer.announced(node, address, now.monotonic);
                        }
                    }
                    Err(error) => tracing::debug!(lease_id, %error, "peer record not taken"),
                }
            }
        }

        let view = View {
            own_lease_id: lease_id,
            finalized_block: head.number,
            finality_lag: head.finality_lag,
            max_finality_lag: MAX_FINALITY_LAG,
            own: &own,
            preshared: &arrived.preshared,
            members,
        };
        let book = &self.state.entry(lease_id).or_default().book;
        match desired(&view, book) {
            Desired::Detach => {
                self.leave(lease_id, true).await?;
                Ok(Report::NotMeshed)
            }
            Desired::Stale => {
                self.drop_peers(lease_id).await?;
                Ok(Report::Stale)
            }
            Desired::Peers { mut peers, states } => {
                if let Some(record) = self.state.get(&lease_id) {
                    let handshakes = self.handshakes.get(&lease_id);
                    ration(
                        &mut self.dialer,
                        &record.book,
                        members,
                        handshakes.map_or(&[], Vec::as_slice),
                        &mut peers,
                        head.number.saturating_add(head.finality_lag),
                        now,
                    );
                }
                let handshakes = self.set_peers(lease_id, peers).await?;
                self.handshakes.insert(lease_id, handshakes.clone());
                self.heard.retain(|(own, peer), _| {
                    *own != lease_id || states.iter().any(|(listed, _)| listed == peer)
                });
                let peers = states
                    .into_iter()
                    .map(|(peer, state)| {
                        let key = members
                            .iter()
                            .find(|m| m.lease_id == peer)
                            .and_then(|m| m.wg_public_key.as_ref());
                        let handshake = key
                            .filter(|_| {
                                matches!(state, PeerState::Configured | PeerState::OldRecord)
                            })
                            .and_then(|key| handshakes.iter().find(|h| h.public_key == *key));
                        let since = self.heard.entry((lease_id, peer)).or_insert(now.monotonic);
                        PeerReport {
                            lease_id: peer,
                            state,
                            link: link(handshake, since, now),
                        }
                    })
                    .collect();
                Ok(Report::Meshed { published, peers })
            }
        }
    }

    /// The lease's membership and its network's members, all at `head`. The
    /// flag says that the lease itself is over, not merely out of a network.
    #[allow(clippy::type_complexity)]
    /// The private key to configure, after publishing whatever the chain is
    /// missing, and whether the chain shows it.
    async fn key(
        &mut self,
        lease_id: u64,
        on_chain: Option<&Key>,
        members: &[Member],
        head: Head,
        stale: bool,
    ) -> Result<(Key, bool), String> {
        let failed = |error: io::Error| format!("mesh key: {error}");
        let staged = self.keys.staged(lease_id).map_err(failed)?;
        if let Some(staged) = &staged {
            if on_chain == Some(&public_of(staged)) {
                self.keys.promote(lease_id).map_err(failed)?;
            }
        }
        let mut private = self.keys.private_key(lease_id).map_err(failed)?;
        let published = on_chain == Some(&public_of(&private));
        // Another member shows a key that is not on the chain for this lease
        // yet: it could not be published here, so another is made.
        let shown = |key: &Key| {
            members
                .iter()
                .any(|m| m.lease_id != lease_id && m.wg_public_key.as_ref() == Some(key))
        };
        match self.keys.staged(lease_id).map_err(failed)? {
            Some(next) if shown(&public_of(&next)) => {
                self.keys.unstage(lease_id).map_err(failed)?;
                self.keys.stage(lease_id).map_err(failed)?;
            }
            None if !published && shown(&public_of(&private)) => {
                self.keys.destroy(lease_id).map_err(failed)?;
                private = self.keys.private_key(lease_id).map_err(failed)?;
            }
            _ => {}
        }
        // What the chain should show next.
        let wanted = match self.keys.staged(lease_id).map_err(failed)? {
            Some(next) => public_of(&next),
            None => public_of(&private),
        };
        let pending = self.submitted.get(&lease_id).is_some_and(|(key, block)| {
            *key == wanted && head.number < block.saturating_add(REPUBLISH_AFTER)
        });
        if on_chain != Some(&wanted) && !pending && !stale {
            // A refusal (no funds, during a rotation) does not stop the pass:
            // the peers still have to follow the chain. It is tried again.
            match self.chain.publish_mesh_key(lease_id, wanted.clone()).await {
                Ok(()) => {
                    self.submitted.insert(lease_id, (wanted, head.number));
                }
                Err(error) => tracing::warn!(lease_id, %error, "cannot publish the mesh key"),
            }
        }
        Ok((private, published))
    }

    /// The port the lease already has, or the lowest one free.
    fn port(&mut self, lease_id: u64) -> Result<u16, String> {
        if let Some(port) = self.state.get(&lease_id).and_then(|r| r.port) {
            if self.ports.contains(&port) {
                return Ok(port);
            }
        }
        let used: BTreeSet<u16> = self.state.values().filter_map(|r| r.port).collect();
        let free = self
            .ports
            .clone()
            .find(|port| !used.contains(port))
            .ok_or("no mesh port left")?;
        self.state.entry(lease_id).or_default().port = Some(free);
        Ok(free)
    }

    /// Gives an interface the controller put somewhere its peer set.
    async fn set_peers(
        &mut self,
        lease_id: u64,
        peers: Vec<Peer>,
    ) -> Result<Vec<Handshake>, String> {
        let Some(record) = self.state.get(&lease_id).filter(|r| r.attached.is_some()) else {
            return Ok(Vec::new());
        };
        let request = Request::SetPeers {
            lease_id,
            container_id: record.container_id.clone(),
            peers: peers.clone(),
        };
        let handshakes = self.helper.call(request).await?;
        self.applied.insert(lease_id, peers);
        Ok(handshakes)
    }

    /// Takes every peer off the lease's interface.
    async fn drop_peers(&mut self, lease_id: u64) -> Result<(), String> {
        self.set_peers(lease_id, Vec::new()).await.map(drop)
    }

    /// Removes the interface the controller put somewhere, if it did.
    async fn detach(&mut self, lease_id: u64) -> Result<(), String> {
        let Some(record) = self.state.get_mut(&lease_id) else {
            return Ok(());
        };
        if record.attached.is_some() {
            let request = Request::Detach {
                lease_id,
                container_id: record.container_id.clone(),
            };
            self.helper.call(request).await?;
            record.attached = None;
            self.applied.remove(&lease_id);
        }
        Ok(())
    }

    /// Removes the lease's interface and key. `ended` also forgets the
    /// senders' sequences; a lease that only left a network may rejoin it, and
    /// must not then take an old record again.
    async fn leave(&mut self, lease_id: u64, ended: bool) -> Result<(), String> {
        // The key stays until the interface is known to be gone.
        if let Err(error) = self.detach(lease_id).await {
            // The interface stays: at least nobody stays on it.
            if let Err(error) = self.drop_peers(lease_id).await {
                tracing::warn!(lease_id, %error, "cannot take the peers off");
            }
            return Err(error);
        }
        self.keys
            .destroy(lease_id)
            .map_err(|error| format!("mesh key: {error}"))?;
        self.records.forget(lease_id).await;
        self.submitted.remove(&lease_id);
        self.heard.retain(|(own, _), _| *own != lease_id);
        if ended {
            self.state.remove(&lease_id);
            self.read_at.remove(&lease_id);
        } else if let Some(record) = self.state.get_mut(&lease_id) {
            record.port = None;
            record.book.forget_records();
        }
        Ok(())
    }

    fn save(&mut self) -> io::Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(&self.state)?);
        if bytes == self.saved {
            return Ok(());
        }
        private_file::replace(&self.directory.join(STATE_FILE), &bytes)?;
        self.saved = bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
