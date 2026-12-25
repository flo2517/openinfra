use super::*;
use crate::cadence::{Cadence, HEAD_POLL};
use crate::protocol::Peer;
use std::sync::{Arc, Mutex};

const OWN: u64 = 1;
const OTHER: u64 = 2;
const CONSUMER: AccountId = [7; 32];
const TAG: NetworkTag = [8; 32];

#[derive(Default)]
struct State {
    head: u64,
    lag: u64,
    down: bool,
    memberships: HashMap<u64, Membership>,
    leases: HashMap<u64, LeaseState>,
    published: Vec<(u64, Key)>,
    records: Vec<PeerRecord>,
    requests: Vec<Request>,
    handshakes: Vec<Handshake>,
    helper_down: bool,
    /// What the interface holds: the last peer set the helper took.
    on_interface: Vec<Peer>,
    publish_refused: bool,
    /// The helper refuses these two calls, and takes the others.
    attach_refused: bool,
    detach_refused: bool,
    genesis: u8,
    /// Every read of a membership or a lease takes this long.
    slow: Option<Duration>,
    /// The lease whose membership is never answered.
    hung: Option<u64>,
    /// The next read of this kind, for this lease, is answered too late.
    late: Option<(&'static str, u64)>,
    /// Every read of the chain asked for, but the head.
    asked: Vec<(&'static str, u64)>,
}

/// One fake for the chain, the mailboxes and the helper.
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<State>>);

impl Fake {
    fn with<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut self.0.lock().unwrap())
    }

    fn join(&self, lease_id: u64, slot: u8) {
        self.with(|s| {
            let membership = Membership {
                consumer: CONSUMER,
                network_tag: TAG,
                slot,
                wg_public_key: None,
            };
            s.memberships.insert(lease_id, membership);
            let open = LeaseState {
                open: true,
                end_block: 1_000,
                signer: [9; 32],
            };
            s.leases.insert(lease_id, open);
        });
    }

    fn set_key(&self, lease_id: u64, key: Key) {
        self.with(|s| s.memberships.get_mut(&lease_id).unwrap().wg_public_key = Some(key));
    }

    /// Finality catches up with every key submitted.
    fn finalize(&self) {
        let published = self.with(|s| std::mem::take(&mut s.published));
        for (lease_id, key) in published {
            self.set_key(lease_id, key);
        }
    }

    /// The peer's key is on-chain and its record delivered.
    fn peer(&self, lease_id: u64, slot: u8, key: u8, sequence: u64) {
        self.join(lease_id, slot);
        self.set_key(lease_id, Key([key; 32]));
        self.with(|s| {
            s.records.retain(|r| r.sender_lease_id != lease_id);
            s.records.push(PeerRecord {
                sender_node: [9; 32],
                signer: [9; 32],
                // Filled by the exchange from the turn it is asked in.
                consumer: CONSUMER,
                network_tag: TAG,
                recipient_key: Key([0; 32]),
                sender_lease_id: lease_id,
                wg_public_key: Key([key; 32]),
                endpoint: Some("203.0.113.9:51820".parse().unwrap()),
                preshared_key: Key([5; 32]),
                sequence,
                deadline_block: 900,
            });
        });
    }

    fn requests(&self) -> Vec<Request> {
        self.with(|s| std::mem::take(&mut s.requests))
    }

    async fn late(&self, kind: &'static str, lease_id: u64) {
        self.with(|s| s.asked.push((kind, lease_id)));
        if self.with(|s| s.late.take_if(|late| *late == (kind, lease_id)).is_some()) {
            tokio::time::sleep(READ_LIMIT * 2).await;
        }
    }

    async fn wait(&self) {
        if let Some(slow) = self.with(|s| s.slow) {
            tokio::time::sleep(slow).await;
        }
    }
}

impl MeshChain for Fake {
    async fn head(&self) -> Result<Head, String> {
        self.with(|s| {
            if s.down {
                return Err("down".into());
            }
            Ok(Head {
                hash: [0; 32],
                number: s.head,
                finality_lag: s.lag,
                genesis: [s.genesis; 32],
            })
        })
    }

    async fn membership(&self, _: BlockHash, id: u64) -> Result<Option<Membership>, String> {
        if self.with(|s| s.hung == Some(id)) {
            std::future::pending::<()>().await;
        }
        self.late("membership", id).await;
        self.wait().await;
        Ok(self.with(|s| s.memberships.get(&id).cloned()))
    }

    async fn slots(
        &self,
        _: BlockHash,
        consumer: AccountId,
        tag: NetworkTag,
    ) -> Result<Vec<Option<u64>>, String> {
        self.late("slots", 0).await;
        Ok(self.with(|s| {
            let mut slots = vec![None; 16];
            for (id, m) in &s.memberships {
                if m.consumer == consumer && m.network_tag == tag {
                    slots[usize::from(m.slot)] = Some(*id);
                }
            }
            slots
        }))
    }

    async fn lease(&self, _: BlockHash, id: u64) -> Result<Option<LeaseState>, String> {
        self.late("lease", id).await;
        self.wait().await;
        Ok(self.with(|s| s.leases.get(&id).copied()))
    }

    async fn publish_mesh_key(&self, lease_id: u64, key: Key) -> Result<(), String> {
        self.with(|s| {
            if s.publish_refused {
                return Err("no funds".into());
            }
            s.published.push((lease_id, key));
            Ok(())
        })
    }
}

impl PeerRecords for Fake {
    async fn exchange(&self, turn: Turn<'_>) -> Arrived {
        let mut records = self.with(|s| s.records.clone());
        for record in &mut records {
            record.recipient_key = turn.public_key.clone();
        }
        Arrived {
            records,
            preshared: BTreeMap::new(),
        }
    }

    async fn forget(&self, _lease_id: u64) {}
}

impl MeshHelper for Fake {
    async fn call(&self, request: Request) -> Result<Vec<Handshake>, String> {
        self.with(|s| {
            if s.helper_down {
                return Err("helper down".into());
            }
            match &request {
                Request::Attach { .. } if s.attach_refused => return Err("refused".into()),
                Request::Detach { .. } if s.detach_refused => return Err("refused".into()),
                // The real helper's rule: one bad peer refuses the whole call.
                Request::SetPeers { peers, .. } => {
                    crate::helper::check_peers(peers)?;
                    s.on_interface = peers.clone();
                }
                _ => {}
            }
            s.requests.push(request);
            Ok(s.handshakes.clone())
        })
    }
}

type Tested = Controller<Fake, Fake, Fake>;

struct World {
    fake: Fake,
    dir: tempfile::TempDir,
    start: Instant,
}

impl World {
    fn new() -> Self {
        let fake = Fake::default();
        fake.with(|s| s.head = 100);
        fake.join(OWN, 0);
        World {
            fake,
            dir: tempfile::tempdir().unwrap(),
            start: Instant::now(),
        }
    }

    fn controller(&self, ports: RangeInclusive<u16>) -> Tested {
        Controller::open(
            self.fake.clone(),
            self.fake.clone(),
            self.fake.clone(),
            self.dir.path().join("mesh"),
            ports,
            |_| None,
        )
        .unwrap()
    }

    fn at(&self, seconds: u64) -> Now {
        Now {
            monotonic: self.start + Duration::from_secs(seconds),
            unix: 10_000 + seconds,
        }
    }

    async fn pass(&self, controller: &mut Tested) -> Report {
        self.pass_at(controller, 0).await
    }

    async fn pass_at(&self, controller: &mut Tested, seconds: u64) -> Report {
        let leases = [local(OWN)];
        let mut reports = controller.reconcile(&leases, self.at(seconds)).await;
        reports.remove(&OWN).unwrap()
    }
}

fn local(lease_id: u64) -> LocalLease {
    LocalLease {
        lease_id,
        container_id: format!("{lease_id:012x}"),
        tenant: Some(CONSUMER),
        role: MeshRole::Workload,
    }
}

fn peers_set(requests: &[Request]) -> Vec<Peer> {
    requests
        .iter()
        .rev()
        .find_map(|r| match r {
            Request::SetPeers { peers, .. } => Some(peers.clone()),
            _ => None,
        })
        .expect("set_peers was called")
}

/// A first pass publishes the own key, and finality shows it: records are
/// only exchanged from then on.
async fn published(world: &World, controller: &mut Tested) {
    world.pass(controller).await;
    world.fake.finalize();
    world.fake.requests();
}

fn attached_key(requests: &[Request]) -> Key {
    requests
        .iter()
        .find_map(|r| match r {
            Request::Attach { private_key, .. } => Some(public_of(private_key)),
            _ => None,
        })
        .expect("attach was called")
}

#[tokio::test]
async fn a_joined_lease_publishes_its_key_and_meets_its_peers() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let report = world.pass(&mut controller).await;
    assert_eq!(
        report,
        Report::Meshed {
            published: false,
            peers: Vec::new()
        }
    );
    let own = attached_key(&world.fake.requests());
    assert_eq!(
        world.fake.with(|s| s.published.clone()),
        [(OWN, own.clone())]
    );
    // Not submitted again while finality is on its way.
    world.pass(&mut controller).await;
    assert_eq!(world.fake.with(|s| s.published.len()), 1);
    world.fake.finalize();

    world.fake.peer(OTHER, 1, 2, 1);
    let report = world.pass(&mut controller).await;
    let peers = peers_set(&world.fake.requests());
    assert_eq!(peers.len(), 1);
    assert_eq!((peers[0].slot, &peers[0].public_key), (1, &Key([2; 32])));
    // Configured, but not reachable without a handshake.
    assert_eq!(
        report,
        Report::Meshed {
            published: true,
            peers: vec![PeerReport {
                lease_id: OTHER,
                state: PeerState::Configured,
                link: Link::Waiting
            }]
        }
    );
    world.fake.with(|s| {
        s.handshakes = vec![Handshake {
            public_key: Key([2; 32]),
            at: Some(9_999),
            endpoint: None,
        }]
    });
    let Report::Meshed { peers, .. } = world.pass(&mut controller).await else {
        panic!("meshed");
    };
    assert_eq!(peers[0].link, Link::Connected);
}

#[tokio::test]
async fn a_peer_that_rotates_leaves_or_expires_is_dropped() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    world.pass(&mut controller).await;
    assert_eq!(peers_set(&world.fake.requests()).len(), 1);

    // Its key changes on-chain before its new record arrives.
    world.fake.set_key(OTHER, Key([3; 32]));
    world.pass(&mut controller).await;
    assert!(peers_set(&world.fake.requests()).is_empty());
    world.fake.peer(OTHER, 1, 3, 2);
    world.pass(&mut controller).await;
    let peers = peers_set(&world.fake.requests());
    assert_eq!(peers[0].public_key, Key([3; 32]));

    // Past its end block, with no terminal transition.
    world
        .fake
        .with(|s| s.leases.get_mut(&OTHER).unwrap().end_block = 100);
    world.pass(&mut controller).await;
    assert!(peers_set(&world.fake.requests()).is_empty());

    // Gone from the network.
    world.fake.peer(OTHER, 1, 3, 3);
    world.pass(&mut controller).await;
    assert_eq!(peers_set(&world.fake.requests()).len(), 1);
    world.fake.with(|s| s.memberships.remove(&OTHER));
    world.pass(&mut controller).await;
    assert!(peers_set(&world.fake.requests()).is_empty());
}

#[tokio::test]
async fn leaving_detaches_and_rejoining_takes_a_new_key_but_no_old_record() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 5);
    world.pass(&mut controller).await;
    let first = attached_key(&world.fake.requests());

    world.fake.with(|s| s.memberships.remove(&OWN));
    assert_eq!(world.pass(&mut controller).await, Report::NotMeshed);
    assert!(matches!(
        world.fake.requests()[..],
        [Request::Detach { lease_id: OWN, .. }]
    ));
    assert!(controller.keys.leases().unwrap().is_empty());
    // Nothing more to do on the next pass.
    world.pass(&mut controller).await;
    assert!(world.fake.requests().is_empty());

    world.fake.join(OWN, 0);
    world.fake.peer(OTHER, 1, 2, 4);
    world.pass(&mut controller).await;
    assert_ne!(attached_key(&world.fake.requests()), first);
    world.fake.finalize();
    world.pass(&mut controller).await;
    let requests = world.fake.requests();
    // Sequence 4 is older than what this lease had accepted.
    assert!(peers_set(&requests).is_empty());
}

#[tokio::test]
async fn an_own_rotation_takes_over_once_the_chain_shows_it() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    world.pass(&mut controller).await;
    let old = attached_key(&world.fake.requests());
    world.fake.finalize();

    controller.rotate(OWN).unwrap();
    world.pass(&mut controller).await;
    // The old key stays on the interface until the new one is finalized.
    assert_eq!(attached_key(&world.fake.requests()), old);
    let new = world.fake.with(|s| s.published[0].1.clone());
    assert_ne!(new, old);
    world.fake.finalize();

    let report = world.pass(&mut controller).await;
    assert_eq!(attached_key(&world.fake.requests()), new);
    assert!(matches!(
        report,
        Report::Meshed {
            published: true,
            ..
        }
    ));
    assert!(controller.keys.staged(OWN).unwrap().is_none());
    assert!(world.fake.with(|s| s.published.is_empty()));
}

#[tokio::test]
async fn an_old_view_drops_every_peer_and_so_does_a_long_outage() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    world.pass(&mut controller).await;
    world.fake.requests();

    world.fake.with(|s| s.lag = MAX_FINALITY_LAG + 1);
    assert_eq!(world.pass(&mut controller).await, Report::Stale);
    assert!(peers_set(&world.fake.requests()).is_empty());
    world.fake.with(|s| s.lag = 0);
    world.pass(&mut controller).await;
    world.fake.requests();

    // Unreadable: kept for as long as the finality bound, then dropped.
    world.fake.with(|s| s.down = true);
    let report = world.pass_at(&mut controller, 60).await;
    assert!(matches!(report, Report::Failed(_)));
    assert!(world.fake.requests().is_empty());
    world.pass_at(&mut controller, 61).await;
    assert!(peers_set(&world.fake.requests()).is_empty());

    // Just restarted and unable to read: the interface may still have peers.
    drop(controller);
    let mut restarted = world.controller(51820..=51821);
    world.pass_at(&mut restarted, 0).await;
    assert!(peers_set(&world.fake.requests()).is_empty());
}

#[tokio::test]
async fn a_restart_keeps_the_port_the_key_and_the_records() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    world.pass(&mut controller).await;
    let before = world.fake.requests();
    drop(controller);

    let mut restarted = world.controller(51820..=51821);
    world.pass(&mut restarted).await;
    assert_eq!(world.fake.requests(), before);
    let state = world.dir.path().join("mesh").join(STATE_FILE);
    let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(state).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test]
async fn a_custodial_lease_is_never_meshed() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let lease = LocalLease {
        tenant: None,
        ..local(OWN)
    };
    let reports = controller.reconcile(&[lease], world.at(0)).await;
    assert_eq!(reports[&OWN], Report::Refused);
    assert!(world.fake.requests().is_empty());
    assert!(world.fake.with(|s| s.published.is_empty()));
}

/// ADR-065 §1: the workload's tenant and the network's must be one.
#[tokio::test]
async fn a_workload_of_another_tenant_is_never_meshed() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    let leases = [LocalLease {
        tenant: Some([1; 32]),
        ..local(OWN)
    }];
    let report = controller.reconcile(&leases, world.at(0)).await;
    assert_eq!(report[&OWN], Report::Refused);
    assert!(matches!(
        world.fake.requests()[..],
        [Request::Detach { lease_id: OWN, .. }]
    ));
    assert!(controller.keys.leases().unwrap().is_empty());
}

#[tokio::test]
async fn a_workload_that_is_gone_is_detached_and_its_port_freed() {
    let world = World::new();
    let mut controller = world.controller(51820..=51820);
    world.fake.join(OTHER, 1);
    let both = [local(OWN), local(OTHER)];
    let reports = controller.reconcile(&both, world.at(0)).await;
    assert_eq!(reports[&OTHER], Report::Failed("no mesh port left".into()));
    world.fake.requests();

    let reports = controller.reconcile(&[local(OTHER)], world.at(0)).await;
    assert!(matches!(reports[&OTHER], Report::Meshed { .. }));
    let requests = world.fake.requests();
    assert!(matches!(
        &requests[0],
        Request::Detach { lease_id: OWN, container_id } if container_id == "000000000001"
    ));
    assert_eq!(controller.keys.leases().unwrap(), [OTHER]);
}

/// ADR-065 §9, rollback: a controller told of no workload (what turning the
/// mesh off does) asks the helper to remove what the mesh made, by lease, and
/// nothing else. A request cannot name an interface, so one that the Control
/// Plane configured stays as it was.
#[tokio::test]
async fn turning_the_mesh_off_removes_only_what_the_mesh_made() {
    let world = World::new();
    let mut controller = world.controller(51820..=51829);
    world.fake.join(OTHER, 1);
    let both = [local(OWN), local(OTHER)];
    controller.reconcile(&both, world.at(0)).await;
    world.fake.requests();

    let failed = controller.reconcile(&[], world.at(10)).await;
    assert!(failed.is_empty(), "{failed:?}");
    let removed: Vec<u64> = world
        .fake
        .requests()
        .into_iter()
        .map(|request| match request {
            Request::Detach { lease_id, .. } => lease_id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(removed, [OWN, OTHER]);
    // A second run has nothing left to ask.
    controller.reconcile(&[], world.at(20)).await;
    assert!(world.fake.requests().is_empty());
}

#[tokio::test]
async fn a_replaced_container_loses_the_old_interface_and_keeps_the_key() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    world.pass(&mut controller).await;
    let key = attached_key(&world.fake.requests());

    let lease = LocalLease {
        container_id: "ffffffffffff".into(),
        ..local(OWN)
    };
    controller.reconcile(&[lease], world.at(0)).await;
    let requests = world.fake.requests();
    assert!(matches!(
        &requests[0],
        Request::Detach { container_id, .. } if container_id == "000000000001"
    ));
    assert_eq!(attached_key(&requests), key);
}

#[tokio::test]
async fn the_key_outlives_an_interface_that_could_not_be_removed() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    world.pass(&mut controller).await;
    world.fake.with(|s| {
        s.memberships.remove(&OWN);
        s.helper_down = true;
    });
    assert!(matches!(
        world.pass(&mut controller).await,
        Report::Failed(_)
    ));
    assert_eq!(controller.keys.leases().unwrap(), [OWN]);
    world.fake.with(|s| s.helper_down = false);
    assert_eq!(world.pass(&mut controller).await, Report::NotMeshed);
    assert!(controller.keys.leases().unwrap().is_empty());
}

#[tokio::test]
async fn a_peer_that_never_answers_is_dialled_less_and_less() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);

    let mut dialled = Vec::new();
    for seconds in (0..3_600).step_by(15) {
        world.pass_at(&mut controller, seconds).await;
        let peer = peers_set(&world.fake.requests()).remove(0);
        assert_eq!(peer.endpoint.is_none(), peer.forget_endpoint);
        if peer.endpoint.is_some() {
            dialled.push(seconds);
        }
    }
    assert_eq!(dialled, [0, 15, 150, 165, 780, 795]);

    // A connected peer keeps the address WireGuard has for it.
    world.fake.with(|s| {
        s.handshakes = vec![Handshake {
            public_key: Key([2; 32]),
            at: Some(13_600),
            endpoint: Some("203.0.113.9:40000".parse().unwrap()),
        }]
    });
    // The first pass only learns of the handshake.
    world.pass_at(&mut controller, 3_600).await;
    world.fake.requests();
    world.pass_at(&mut controller, 3_615).await;
    let peer = peers_set(&world.fake.requests()).remove(0);
    assert_eq!((peer.endpoint, peer.forget_endpoint), (None, false));
}

fn handshake(key: u8, at: Option<u64>) -> Handshake {
    Handshake {
        public_key: Key([key; 32]),
        at,
        endpoint: None,
    }
}

/// The one peer's report.
fn only(report: Report) -> PeerReport {
    let Report::Meshed { peers, .. } = report else {
        panic!("not meshed: {report:?}");
    };
    assert_eq!(peers.len(), 1);
    peers[0]
}

/// A connected peer, as the start of a session.
async fn connected(world: &World, controller: &mut Tested) {
    published(world, controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    world
        .fake
        .with(|s| s.handshakes = vec![handshake(2, Some(10_000))]);
    assert_eq!(only(world.pass(controller).await).link, Link::Connected);
    world.fake.requests();
}

/// ADR-065 §6: unreachable after 3 minutes without a handshake, and never
/// connected without one.
#[tokio::test]
async fn a_partitioned_peer_is_unreachable_after_three_minutes() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    for (seconds, link) in [
        (0, Link::Waiting),
        (180, Link::Waiting),
        (181, Link::Unreachable),
    ] {
        let report = only(world.pass_at(&mut controller, seconds).await);
        assert_eq!(report.link, link, "at {seconds} s");
    }

    // It answers, then the path is cut: 3 minutes after that handshake.
    world
        .fake
        .with(|s| s.handshakes = vec![handshake(2, Some(10_200))]);
    let report = only(world.pass_at(&mut controller, 200).await);
    assert_eq!(report.link, Link::Connected);
    let report = only(world.pass_at(&mut controller, 380).await);
    assert_eq!(report.link, Link::Connected);
    let report = only(world.pass_at(&mut controller, 381).await);
    assert_eq!(report.link, Link::Unreachable);

    // The helper forgetting the handshake does not restart the count.
    world.fake.with(|s| s.handshakes = vec![handshake(2, None)]);
    let report = only(world.pass_at(&mut controller, 390).await);
    assert_eq!(report.link, Link::Unreachable);
}

/// ADR-065 §6: expiry holds at the end block, with no terminal transition,
/// while the session runs.
#[tokio::test]
async fn expiry_mid_session_removes_the_peer_then_the_interface() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    connected(&world, &mut controller).await;

    world
        .fake
        .with(|s| s.leases.get_mut(&OTHER).unwrap().end_block = s.head);
    let report = only(world.pass(&mut controller).await);
    assert!(peers_set(&world.fake.requests()).is_empty());
    assert_eq!(report.state, PeerState::LeaseEnded);
    assert_ne!(report.link, Link::Connected);

    // The own lease's end takes the interface and the key with it.
    world
        .fake
        .with(|s| s.leases.get_mut(&OWN).unwrap().end_block = s.head);
    assert_eq!(world.pass(&mut controller).await, Report::NotMeshed);
    assert!(matches!(
        world.fake.requests()[..],
        [Request::Detach { lease_id: OWN, .. }]
    ));
    assert!(controller.keys.leases().unwrap().is_empty());
}

/// ADR-065 §6: a revoked peer is gone in the first pass that reads the
/// finalized revocation, even while its handshake is recent.
#[tokio::test]
async fn revocation_removes_a_connected_peer_in_the_next_pass() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    connected(&world, &mut controller).await;
    world.fake.with(|s| s.memberships.remove(&OTHER));
    let report = world.pass(&mut controller).await;
    assert!(peers_set(&world.fake.requests()).is_empty());
    assert_eq!(
        report,
        Report::Meshed {
            published: true,
            peers: Vec::new()
        }
    );
}

/// ADR-065 §3: a record under a key the chain does not show configures
/// nothing, and neither does one from a lease that is not a member.
#[tokio::test]
async fn a_wrong_key_or_a_stranger_configures_no_peer() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    // The record still carries key 2; the chain now shows key 3.
    world.fake.set_key(OTHER, Key([3; 32]));
    let report = only(world.pass(&mut controller).await);
    assert!(peers_set(&world.fake.requests()).is_empty());
    assert_eq!(report.state, PeerState::NoRecord);

    // A record from a lease the network does not list.
    world.fake.peer(OTHER, 1, 3, 2);
    world.fake.with(|s| s.memberships.remove(&OTHER));
    world.pass(&mut controller).await;
    assert!(peers_set(&world.fake.requests()).is_empty());
}

/// Blocks are turned into time with a constant; this fails if the runtime's
/// block time moves without it.
/// The slots of the peers the interface holds.
fn on_interface(world: &World) -> Vec<u8> {
    world
        .fake
        .with(|s| s.on_interface.iter().map(|p| p.slot).collect())
}

fn leaves(world: &World, lease_id: u64) {
    world.fake.with(|s| {
        s.memberships.remove(&lease_id);
        s.records.retain(|r| r.sender_lease_id != lease_id);
    });
}

/// Two peers, at slots 1 and 2, both on the interface.
async fn two_peers(world: &World, controller: &mut Tested) {
    published(world, controller).await;
    world.fake.peer(2, 1, 2, 1);
    world.fake.peer(3, 2, 3, 1);
    world.pass(controller).await;
    assert_eq!(on_interface(world), [1, 2]);
}

/// A member that publishes another member's key must not stop revocations.
#[tokio::test]
async fn a_repeated_key_configures_neither_and_freezes_nothing() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    two_peers(&world, &mut controller).await;
    world.fake.peer(4, 3, 2, 1);
    let report = world.pass(&mut controller).await;
    assert_eq!(on_interface(&world), [2]);
    let Report::Meshed { peers, .. } = report else {
        panic!("expected a mesh, got {report:?}");
    };
    let repeated = |lease_id| {
        peers
            .iter()
            .any(|p| p.lease_id == lease_id && p.state == PeerState::KeyRepeated)
    };
    assert!(repeated(2) && repeated(4), "{peers:?}");
    leaves(&world, 3);
    world.pass(&mut controller).await;
    assert_eq!(on_interface(&world), Vec::<u8>::new());
}

#[tokio::test]
async fn a_record_naming_port_zero_is_not_taken_and_freezes_nothing() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    two_peers(&world, &mut controller).await;
    world.fake.peer(4, 3, 4, 1);
    world.fake.with(|s| {
        for record in s.records.iter_mut().filter(|r| r.sender_lease_id == 4) {
            record.endpoint = Some("203.0.113.9:0".parse().unwrap());
        }
    });
    leaves(&world, 3);
    world.pass(&mut controller).await;
    assert_eq!(on_interface(&world), [1]);
}

#[tokio::test]
async fn a_refused_publication_of_the_next_key_does_not_keep_a_revoked_peer() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    two_peers(&world, &mut controller).await;
    controller.rotate(OWN).unwrap();
    world.fake.with(|s| s.publish_refused = true);
    leaves(&world, 3);
    let report = world.pass(&mut controller).await;
    assert!(matches!(report, Report::Meshed { .. }), "{report:?}");
    assert_eq!(on_interface(&world), [1]);
}

#[tokio::test]
async fn a_failed_pass_still_removes_a_revoked_peer_and_in_time_every_peer() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    two_peers(&world, &mut controller).await;
    world.fake.with(|s| s.attach_refused = true);
    leaves(&world, 3);
    let report = world.pass_at(&mut controller, 10).await;
    assert!(matches!(report, Report::Failed(_)), "{report:?}");
    assert_eq!(on_interface(&world), [1]);
    // Nothing was applied for more than a minute: nobody stays.
    world.pass_at(&mut controller, 61).await;
    assert_eq!(on_interface(&world), Vec::<u8>::new());
}

#[tokio::test]
async fn an_interface_that_cannot_be_removed_keeps_no_peer() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    two_peers(&world, &mut controller).await;
    world.fake.with(|s| s.detach_refused = true);
    leaves(&world, OWN);
    let report = world.pass(&mut controller).await;
    assert!(matches!(report, Report::Failed(_)), "{report:?}");
    assert_eq!(on_interface(&world), Vec::<u8>::new());
}

/// The same for a key staged by a rotation.
#[tokio::test]
async fn a_staged_key_another_member_shows_first_is_replaced() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.pass(&mut controller).await;
    controller.rotate(OWN).unwrap();
    world.pass(&mut controller).await;
    let first = world.fake.with(|s| s.published.pop()).unwrap().1;
    world.fake.join(2, 1);
    world.fake.set_key(2, first.clone());
    world.pass(&mut controller).await;
    let second = world.fake.with(|s| s.published.pop()).unwrap().1;
    assert_ne!(first, second);
}

/// The chain refuses a key another member shows, so the Agent makes another.
#[tokio::test]
async fn a_key_another_member_shows_first_is_replaced() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    world.pass(&mut controller).await;
    let first = world.fake.with(|s| s.published.pop()).unwrap().1;
    world.fake.join(2, 1);
    world.fake.set_key(2, first.clone());
    world.pass(&mut controller).await;
    let second = world.fake.with(|s| s.published.pop()).unwrap().1;
    assert_ne!(first, second);
}

#[test]
fn the_block_time_is_the_runtimes() {
    let runtime = include_str!("../../../../../blockchain/runtime/src/lib.rs");
    // The runtime names the block time, or only pallet-timestamp's half of it.
    let after = |marker: &str, end: char| {
        runtime
            .split_once(marker)
            .and_then(|(_, rest)| rest.split_once(end))
            .and_then(|(number, _)| number.replace('_', "").parse::<u64>().ok())
    };
    let block = after("pub const BLOCK_TIME_MS: u64 = ", ';').or_else(|| {
        after("type MinimumPeriod = frame::traits::ConstU64<", '>').map(|period| 2 * period)
    });
    assert_eq!(
        BLOCK_TIME,
        Duration::from_millis(block.expect("the runtime's block time"))
    );
}

/// The state file holds pre-shared keys.
#[test]
fn a_state_file_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let world = World::new();
    drop(world.controller(51820..=51821));
    let state = world.dir.path().join("mesh").join(STATE_FILE);
    std::fs::write(&state, b"{}").unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
    let fake = world.fake.clone();
    let opened = Controller::open(
        fake.clone(),
        fake.clone(),
        fake,
        world.dir.path().join("mesh"),
        51820..=51821,
        |_| None,
    );
    assert!(opened.is_err());
}

/// Past its deadline a record still configures its peer (ADR-065 Amendment 2):
/// nothing on chain has changed. Its address is dialled once, then left.
#[tokio::test]
async fn an_old_record_keeps_the_peer_and_its_address_is_dialled_once() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    world.pass(&mut controller).await;
    // The deadline passes and nothing newer arrives.
    world.fake.with(|s| {
        s.head = 900;
        s.records.clear();
    });
    let report = only(world.pass_at(&mut controller, 0).await);
    assert_eq!(report.state, PeerState::OldRecord);
    let peers = peers_set(&world.fake.requests());
    assert!(peers[0].endpoint.is_some() && !peers[0].forget_endpoint);
    world.pass_at(&mut controller, 60).await;
    let peers = peers_set(&world.fake.requests());
    assert!(peers[0].endpoint.is_none() && peers[0].forget_endpoint);
    // Much later, still no second burst.
    world.pass_at(&mut controller, 3_600).await;
    assert!(peers_set(&world.fake.requests())[0].endpoint.is_none());
    // An address the peer's own handshake came from is left to WireGuard.
    let roamed = Handshake {
        public_key: Key([2; 32]),
        at: Some(13_590),
        endpoint: Some("198.51.100.4:51821".parse().unwrap()),
    };
    world.fake.with(|s| s.handshakes = vec![roamed]);
    world.pass_at(&mut controller, 3_605).await;
    let report = only(world.pass_at(&mut controller, 3_610).await);
    assert_eq!(report.link, Link::Connected);
    let peers = peers_set(&world.fake.requests());
    assert_eq!((peers[0].endpoint, peers[0].forget_endpoint), (None, false));
}

#[tokio::test]
async fn an_old_records_address_is_not_dialled_a_day_later() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    world.pass(&mut controller).await;
    world.fake.with(|s| {
        s.head = 900 + 28_801;
        s.records.clear();
        for lease in s.leases.values_mut() {
            lease.end_block = 100_000;
        }
    });
    let report = only(world.pass(&mut controller).await);
    assert_eq!(report.state, PeerState::OldRecord);
    assert!(peers_set(&world.fake.requests())[0].endpoint.is_none());
}

/// What was verified once is not verified again: a changed signing key or
/// another chain drops it.
#[tokio::test]
async fn a_replaced_signer_or_another_chain_drops_the_record() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    world.fake.peer(OTHER, 1, 2, 1);
    world.pass(&mut controller).await;
    assert_eq!(peers_set(&world.fake.requests()).len(), 1);

    world
        .fake
        .with(|s| s.leases.get_mut(&OTHER).unwrap().signer = [1; 32]);
    let report = only(world.pass(&mut controller).await);
    assert_eq!(report.state, PeerState::KeyMismatch);
    assert!(peers_set(&world.fake.requests()).is_empty());

    world.fake.with(|s| {
        s.leases.get_mut(&OTHER).unwrap().signer = [9; 32];
        s.records.clear();
    });
    world.pass(&mut controller).await;
    assert_eq!(peers_set(&world.fake.requests()).len(), 1);
    world.fake.with(|s| s.genesis = 1);
    let report = only(world.pass(&mut controller).await);
    assert_eq!(report.state, PeerState::NoRecord);
    assert!(peers_set(&world.fake.requests()).is_empty());
}

/// A pass is over within its read limit whatever the source does, and a long
/// enough silence drops the peers like any outage.
#[tokio::test(start_paused = true)]
async fn a_slow_source_does_not_hold_up_a_pass() {
    let world = World::new();
    let mut controller = world.controller(51820..=51829);
    connected(&world, &mut controller).await;
    assert_eq!(on_interface(&world), [1]);

    world
        .fake
        .with(|s| s.slow = Some(Duration::from_secs(3600)));
    let started = tokio::time::Instant::now();
    let report = world.pass_at(&mut controller, 10).await;
    assert!(started.elapsed() <= READ_LIMIT, "{:?}", started.elapsed());
    assert!(matches!(report, Report::Failed(_)), "{report:?}");
    // Still inside the outage grace.
    assert_eq!(on_interface(&world), [1]);
    world.pass_at(&mut controller, 600).await;
    assert_eq!(on_interface(&world), [0u8; 0]);
}

/// A full network is read side by side: a source that takes a second for each
/// answer still gives a view.
#[tokio::test(start_paused = true)]
async fn a_full_network_is_read_side_by_side() {
    let world = World::new();
    let mut controller = world.controller(51820..=51829);
    published(&world, &mut controller).await;
    for slot in 1..16 {
        world.fake.peer(100 + u64::from(slot), slot, 10 + slot, 1);
    }
    world.fake.with(|s| s.slow = Some(Duration::from_secs(1)));
    let report = world.pass(&mut controller).await;
    assert!(matches!(report, Report::Meshed { .. }), "{report:?}");
    assert_eq!(on_interface(&world).len(), 15);
}

/// A lease whose reads do not come back costs the others nothing.
#[tokio::test(start_paused = true)]
async fn one_lease_that_cannot_be_read_does_not_hold_up_another() {
    let world = World::new();
    // In a network of its own: its view reads nothing of the first lease.
    world.fake.join(OTHER, 0);
    let mut controller = world.controller(51820..=51829);
    world.fake.with(|s| {
        s.memberships.get_mut(&OTHER).unwrap().network_tag = [3; 32];
        s.hung = Some(OWN);
    });
    let leases = [local(OWN), local(OTHER)];
    let reports = controller.reconcile(&leases, world.at(0)).await;
    assert!(matches!(reports[&OWN], Report::Failed(_)), "{reports:?}");
    assert!(
        matches!(reports[&OTHER], Report::Meshed { .. }),
        "{reports:?}"
    );
}

/// However many of this provider's leases are in a network, a pass reads each
/// of its values once.
#[tokio::test]
async fn a_network_is_read_once_a_pass() {
    let world = World::new();
    let mut controller = world.controller(51820..=51829);
    world.fake.join(OTHER, 1);
    world.fake.join(3, 2);
    let leases = [local(OWN), local(OTHER)];
    world.fake.with(|s| s.asked.clear());
    controller.reconcile(&leases, world.at(0)).await;
    let mut asked = world.fake.with(|s| std::mem::take(&mut s.asked));
    asked.sort_unstable();
    let expected = [
        ("lease", OWN),
        ("lease", OTHER),
        ("lease", 3),
        ("membership", OWN),
        ("membership", OTHER),
        ("membership", 3),
        ("slots", 0),
    ];
    assert_eq!(asked, expected);
}

/// One read over the limit, whichever it is, takes no peer off: only a view
/// that stays unread past the outage grace does (above).
#[tokio::test(start_paused = true)]
async fn one_late_read_keeps_every_peer() {
    let world = World::new();
    let mut controller = world.controller(51820..=51829);
    connected(&world, &mut controller).await;
    for read in [
        ("membership", OWN),
        ("lease", OWN),
        ("slots", 0),
        ("membership", OTHER),
        ("lease", OTHER),
    ] {
        world.fake.with(|s| s.late = Some(read));
        let report = world.pass_at(&mut controller, 10).await;
        assert!(world.fake.with(|s| s.late.is_none()), "{read:?} not made");
        assert!(matches!(report, Report::Failed(_)), "{read:?}: {report:?}");
        assert_eq!(on_interface(&world), [1], "{read:?}");
        let fewer = |r: &Request| matches!(r, Request::SetPeers { peers, .. } if peers.is_empty());
        assert!(!world.fake.requests().iter().any(fewer), "{read:?}");
        let report = only(world.pass_at(&mut controller, 10).await);
        assert_eq!(report.link, Link::Connected, "{read:?}");
    }
}

/// ADR-065 §6, with passes as the Agent makes them: how long after the block
/// that revokes `OTHER` is finalized its peer leaves the interface. With
/// `slow_pass_for`, another member's membership is never answered, and the
/// block lands that long after a pass waiting on it began. That member stays.
async fn removal_after_a_head(slow_pass_for: Option<Duration>) -> Duration {
    const THIRD: u64 = 3;
    let world = World::new();
    let mut controller = world.controller(51820..=51829);
    connected(&world, &mut controller).await;
    world.fake.peer(THIRD, 2, 3, 1);
    world.pass(&mut controller).await;
    assert_eq!(on_interface(&world), [1, 2]);

    let mut cadence = Cadence::start(world.fake.clone(), Duration::from_secs(3600));
    let passes = tokio::spawn(async move {
        let leases = [local(OWN)];
        loop {
            cadence.next().await;
            let now = Now {
                monotonic: Instant::now(),
                unix: 10_000,
            };
            controller.reconcile(&leases, now).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(20)).await;
    if let Some(running) = slow_pass_for {
        world.fake.with(|s| {
            s.hung = Some(THIRD);
            s.head += 1;
        });
        // The head is seen at the next poll.
        tokio::time::sleep(HEAD_POLL + running).await;
    }
    let finalized = tokio::time::Instant::now();
    world.fake.with(|s| {
        s.head += 1;
        s.memberships.remove(&OTHER);
    });
    while on_interface(&world).contains(&1) {
        assert!(
            finalized.elapsed() < Duration::from_secs(60),
            "never removed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let taken = finalized.elapsed();
    assert_eq!(on_interface(&world), [2], "the other member stays");
    passes.abort();
    taken
}

#[tokio::test(start_paused = true)]
async fn a_revoked_peer_is_removed_at_the_next_head() {
    let taken = removal_after_a_head(None).await;
    assert!(taken <= HEAD_POLL + Duration::from_millis(100), "{taken:?}");
}

/// The head lands while a pass waits for a read that takes all the time a pass
/// has: it waits for that pass, then has its own. The read that never comes
/// back holds up no removal that the other reads show.
#[tokio::test(start_paused = true)]
async fn a_head_during_a_slow_pass_still_removes_within_ten_seconds() {
    for running in [100, 1_500, 3_900] {
        let taken = removal_after_a_head(Some(Duration::from_millis(running))).await;
        assert!(taken <= Duration::from_secs(10), "{running}: {taken:?}");
    }
}

fn database_lease(role: MeshRole) -> LocalLease {
    LocalLease { role, ..local(OWN) }
}

#[tokio::test]
async fn a_database_helper_is_never_attached() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let reports = controller
        .reconcile(&[database_lease(MeshRole::DatabaseHelper)], world.at(0))
        .await;
    assert_eq!(reports[&OWN], Report::Refused);
    assert!(!world
        .fake
        .requests()
        .iter()
        .any(|r| matches!(r, Request::Attach { .. })));
}

#[tokio::test]
async fn a_database_server_is_not_attached_before_its_first_start_is_complete() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let reports = controller
        .reconcile(
            &[database_lease(MeshRole::DatabaseServer { ready: false })],
            world.at(0),
        )
        .await;
    assert_eq!(reports[&OWN], Report::Refused);
    assert!(!world
        .fake
        .requests()
        .iter()
        .any(|r| matches!(r, Request::Attach { .. })));
}

#[tokio::test]
async fn a_ready_database_server_is_attached() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let lease = database_lease(MeshRole::DatabaseServer { ready: true });
    let reports = controller.reconcile(&[lease], world.at(0)).await;
    assert!(!matches!(reports[&OWN], Report::Refused));
    assert!(world
        .fake
        .requests()
        .iter()
        .any(|r| matches!(r, Request::Attach { .. })));
}

#[tokio::test]
async fn a_lease_of_unknown_role_is_never_attached() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let reports = controller
        .reconcile(&[database_lease(MeshRole::Unknown)], world.at(0))
        .await;
    assert_eq!(reports[&OWN], Report::Refused);
    assert!(!world
        .fake
        .requests()
        .iter()
        .any(|r| matches!(r, Request::Attach { .. })));
}

#[tokio::test]
async fn a_database_server_is_attached_again_after_a_container_restart() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    world.pass(&mut controller).await;
    let attaches = |requests: &[Request]| {
        requests
            .iter()
            .filter(|r| matches!(r, Request::Attach { .. }))
            .count()
    };
    // The fake's log is taken by each read: this read is the first pass's, and only the next pass is counted.
    let first = attaches(&world.fake.requests());
    assert_eq!(first, 1);

    // The server's container was restarted: a new container id. The old interface goes and the new one comes up.
    let restarted = LocalLease {
        container_id: "eeeeeeeeeeee".into(),
        ..database_lease(MeshRole::DatabaseServer { ready: true })
    };
    controller.reconcile(&[restarted], world.at(10)).await;
    let requests = world.fake.requests();
    assert_eq!(attaches(&requests), 1);
    assert!(requests.iter().any(|r| matches!(r, Request::Detach { .. })));
}

#[tokio::test]
async fn a_database_server_is_attached_again_after_an_agent_restart_while_ready() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let lease = database_lease(MeshRole::DatabaseServer { ready: true });
    controller.reconcile(&[lease], world.at(0)).await;
    drop(controller);

    // A restarted Agent reads the ready flag from disk; with it, the server joins again.
    let mut restarted = world.controller(51820..=51821);
    let lease = database_lease(MeshRole::DatabaseServer { ready: true });
    let reports = restarted.reconcile(&[lease], world.at(20)).await;
    assert!(!matches!(reports[&OWN], Report::Refused));
}

#[tokio::test]
async fn a_database_server_is_not_attached_after_an_agent_restart_until_its_flag_is_read() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    let lease = database_lease(MeshRole::DatabaseServer { ready: true });
    controller.reconcile(&[lease], world.at(0)).await;
    drop(controller);

    // The flag is not on disk after the restart: the server stays out, and nothing else is attached.
    let mut restarted = world.controller(51820..=51821);
    let lease = database_lease(MeshRole::DatabaseServer { ready: false });
    let reports = restarted.reconcile(&[lease], world.at(20)).await;
    assert_eq!(reports[&OWN], Report::Refused);
}

/// Two leases of two tenants that name one container: the second tenant's tunnel must not be attached
/// to that container. The namespace holds only its own tenant's interface.
#[tokio::test]
async fn a_second_tenants_tunnel_is_not_attached_to_a_shared_container() {
    const SECOND: [u8; 32] = [5; 32];
    let world = World::new();
    world.fake.join(OTHER, 2);
    world
        .fake
        .with(|s| s.memberships.get_mut(&OTHER).unwrap().consumer = SECOND);
    let mut controller = world.controller(51820..=51822);
    let leases = [
        local(OWN),
        LocalLease {
            lease_id: OTHER,
            container_id: "000000000001".into(),
            tenant: Some(SECOND),
            role: MeshRole::Workload,
        },
    ];
    let _ = controller.reconcile(&leases, world.at(0)).await;
    let attached_to_shared: Vec<_> = world
        .fake
        .requests()
        .into_iter()
        .filter(|r| {
            matches!(r, Request::Attach { lease_id: OTHER, container_id, .. } if container_id == "000000000001")
        })
        .collect();
    assert!(
        attached_to_shared.is_empty(),
        "the second tenant's tunnel was attached to a container another tenant's lease names: {attached_to_shared:?}"
    );
}

/// The same lease listed twice (a database and its lease record) names one tenant: it is not contested.
#[tokio::test]
async fn the_same_lease_listed_twice_is_not_contested() {
    let world = World::new();
    let mut controller = world.controller(51820..=51821);
    published(&world, &mut controller).await;
    let leases = [local(OWN), local(OWN)];
    let report = controller.reconcile(&leases, world.at(0)).await;
    assert!(
        !matches!(report[&OWN], Report::Refused),
        "one lease listed twice was refused: {:?}",
        report[&OWN]
    );
    assert!(world
        .fake
        .requests()
        .iter()
        .any(|r| matches!(r, Request::Attach { lease_id: OWN, .. })));
}
