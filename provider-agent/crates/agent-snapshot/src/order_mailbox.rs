//! Reads snapshot orders from the sealed mailbox (ADR-057 Amendment 4; the proposal in
//! /mnt/project-files/snapshot/order-mailbox-proposal.md).
//!
//! An order is fetched by lease and sequence: `GET <prefix>/snapshot-orders/<lease>/<seq>`.
//! The envelope's HPKE info includes the sequence, so the reader asks only for sequences
//! after the ledger's last one, within a look-ahead window of [`MAX_LOOKAHEAD`].
//!
//! The reader runs the same order checks the caller runs (`order::verify_order`) before it
//! picks an order. An entry the caller would refuse (expired, a bad signature, the wrong
//! consistency mode, the wrong lease) is skipped here, so it cannot hold the lease at its
//! sequence. The window lets a lease go past a damaged, forged or expired entry. Nothing
//! read here is recorded: the ledger records a sequence only when the pass starts, so a
//! skipped sequence is never replayed, and a sequence at or below the ledger's last is never
//! taken again.
//!
//! A read that fails (a transport error or a reply that is not a 200 or 404) stops that lease's
//! scan for the round: the position could not be read, so nothing above it is taken. A 404,
//! or an entry that can never become valid, is a definitive answer and the scan goes on.
//! One lease's failure does not stop the other leases in a round.
//!
//! A skipped order can still run later, if no sequence above it has run: an order can run at
//! any time up to the expiry the tenant signed. The expiry cap is enforced by the tenant's
//! client when it signs. The Agent also refuses an order whose expiry is more than the cap past
//! the finalized head at the time of the check. Such an order is skipped, and it can run once
//! its expiry is within the cap, as long as no higher sequence has run.
//!
//! A hostile mailbox costs at most a timeout and a body cap per fetch, and at most
//! [`MAX_FETCHES_PER_ROUND`] fetches per round.
//!
//! Invariant (SR1): a sequence carries a single order forever. The tenant never signs a second
//! order at a sequence it has used, even when the first has expired. The scan may pass a dead
//! sequence and record the advance, and once it has passed one it never reads that sequence
//! again. Showing an old entry again, or writing a new one at a used sequence, would lose the
//! new order; the tenant takes the next sequence instead.

use std::future::Future;
use std::time::Instant;

#[cfg(test)]
use std::net::SocketAddr;
#[cfg(test)]
use std::time::Duration;

use agent_chain::hybridkem::PrivateKey;

use crate::caller::AgentIdentity;
use crate::envelope;
use crate::order::{self, verify_order, Expected, OrderError, SnapshotOrder};
use crate::run;

/// The largest sealed order accepted from a mailbox.
pub const MAX_ENVELOPE: usize = 64 * 1024;
/// The largest status line and headers accepted.
pub const MAX_HEAD: usize = 8 * 1024;
/// How many positions one lease's scan may step over (absent or skipped) before it stops. Dead
/// positions (expired, validly signed) do not count, since the ledger advances past them.
pub const MAX_LOOKAHEAD: u64 = 4;
/// The most dead positions one pass may advance over. Past it the scan stops and the ledger
/// moves to the last dead position; the next pass continues from there.
pub const MAX_DEAD_PER_PASS: u64 = 16;
/// Fetches one round may make, across every lease. A round stops at this count.
pub const MAX_FETCHES_PER_ROUND: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum MailboxError {
    /// The connection, the write, the read or the timeout failed.
    Transport,
    /// The read's overall deadline passed before the reply was complete.
    DeadlineExceeded,
    /// The reply is not a 200 or 404 with an exact, bounded body.
    BadReply,
}

/// Where a lease's sealed orders are read from. The production source is the agent-chain order
/// channel, which goes through the Agent's mailbox channel; the fixed-address reader is for tests.
pub trait OrderFetch: Sync {
    /// The sealed envelopes held at `lease_id`/`sequence`, one per mailbox that holds one, and
    /// whether some mailbox did not answer. The read must finish by `deadline`.
    fn fetch(
        &self,
        lease_id: u64,
        sequence: u64,
        deadline: Instant,
    ) -> impl Future<Output = Result<agent_chain::order_channel::Replies, MailboxError>> + Send;
}

impl OrderFetch for agent_chain::order_channel::OrderChannel {
    async fn fetch(
        &self,
        lease_id: u64,
        sequence: u64,
        deadline: Instant,
    ) -> Result<agent_chain::order_channel::Replies, MailboxError> {
        agent_chain::order_channel::OrderChannel::fetch(
            self,
            lease_id,
            sequence,
            MAX_ENVELOPE,
            deadline,
        )
        .await
        .map_err(|error| match error {
            agent_chain::order_channel::OrderChannelError::DeadlineExceeded => {
                MailboxError::DeadlineExceeded
            }
            agent_chain::order_channel::OrderChannelError::Transport => MailboxError::Transport,
        })
    }
}

#[cfg(test)]
pub use fixed_address::{parse_reply, OrderMailbox};

/// The fixed-address reader: one TCP endpoint, plain HTTP. Tests only. The production reader is
/// the agent-chain order channel, so this type is not reachable from a production path.
#[cfg(test)]
mod fixed_address {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::{Duration, Instant};

    use super::{MailboxError, OrderFetch, MAX_ENVELOPE, MAX_HEAD};

    /// One mailbox endpoint: the address, the Host header, the path prefix and a timeout.
    pub struct OrderMailbox {
        addr: SocketAddr,
        host_header: String,
        path_prefix: String,
        timeout: Duration,
    }

    impl OrderMailbox {
        pub fn new(
            addr: SocketAddr,
            host_header: &str,
            path_prefix: &str,
            timeout: Duration,
        ) -> Self {
            Self {
                addr,
                host_header: host_header.to_string(),
                path_prefix: path_prefix.trim_end_matches('/').to_string(),
                timeout,
            }
        }

        /// The sealed envelope at `lease_id`/`sequence`, or `None` when there is none. The whole
        /// read, connect included, must finish by `deadline`: a slow reply cannot hold the
        /// call past it, however it trickles.
        pub fn fetch(
            &self,
            lease_id: u64,
            sequence: u64,
            deadline: Instant,
        ) -> Result<Option<Vec<u8>>, MailboxError> {
            self.get(&format!("/snapshot-orders/{lease_id}/{sequence}"), deadline)
        }

        /// The lowest sequence the mailbox holds for `lease_id`, or `None` when it holds none.
        /// The mailbox is not trusted for this: the caller uses it only as a scan start.
        pub fn lowest(
            &self,
            lease_id: u64,
            deadline: Instant,
        ) -> Result<Option<u64>, MailboxError> {
            let Some(body) = self.get(&format!("/snapshot-orders/{lease_id}"), deadline)? else {
                return Ok(None);
            };
            let text = std::str::from_utf8(&body).map_err(|_| MailboxError::BadReply)?;
            text.parse::<u64>()
                .map(Some)
                .map_err(|_| MailboxError::BadReply)
        }

        /// One GET of `path` under the mailbox's prefix, within `deadline`; a 404 is `None`.
        fn get(&self, path: &str, deadline: Instant) -> Result<Option<Vec<u8>>, MailboxError> {
            let remaining = |now: Instant| -> Result<Duration, MailboxError> {
                deadline
                    .checked_duration_since(now)
                    .filter(|d| !d.is_zero())
                    .map(|d| d.min(self.timeout))
                    .ok_or(MailboxError::DeadlineExceeded)
            };
            let mut stream = TcpStream::connect_timeout(&self.addr, remaining(Instant::now())?)
                .map_err(|_| MailboxError::Transport)?;
            stream
                .set_write_timeout(Some(remaining(Instant::now())?))
                .map_err(|_| MailboxError::Transport)?;
            let request = format!(
                "GET {}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                self.path_prefix, self.host_header
            );
            stream
                .write_all(request.as_bytes())
                .map_err(|_| MailboxError::Transport)?;
            let limit = MAX_HEAD + MAX_ENVELOPE + 1;
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            while raw.len() < limit {
                stream
                    .set_read_timeout(Some(remaining(Instant::now())?))
                    .map_err(|_| MailboxError::Transport)?;
                let want = chunk.len().min(limit - raw.len());
                match stream.read(&mut chunk[..want]) {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        return Err(MailboxError::DeadlineExceeded)
                    }
                    Err(_) => return Err(MailboxError::Transport),
                }
            }
            parse_reply(&raw)
        }
    }

    /// Parses a reply: 404 is `None`; 200 needs a Content-Length equal to the body, within the cap.
    pub fn parse_reply(raw: &[u8]) -> Result<Option<Vec<u8>>, MailboxError> {
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(MailboxError::BadReply)?;
        if split > MAX_HEAD {
            return Err(MailboxError::BadReply);
        }
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| MailboxError::BadReply)?;
        let body = &raw[split + 4..];
        let mut lines = head.split("\r\n");
        let code = lines
            .next()
            .and_then(|status| status.split_whitespace().nth(1))
            .ok_or(MailboxError::BadReply)?;
        match code {
            "404" => return Ok(None),
            "200" => {}
            _ => return Err(MailboxError::BadReply),
        }
        let mut content_length = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse::<usize>().ok();
                }
            }
        }
        match content_length {
            Some(len) if len == body.len() && len <= MAX_ENVELOPE => Ok(Some(body.to_vec())),
            _ => Err(MailboxError::BadReply),
        }
    }

    impl OrderFetch for OrderMailbox {
        async fn fetch(
            &self,
            lease_id: u64,
            sequence: u64,
            deadline: Instant,
        ) -> Result<agent_chain::order_channel::Replies, MailboxError> {
            Ok(agent_chain::order_channel::Replies {
                bodies: OrderMailbox::fetch(self, lease_id, sequence, deadline)?
                    .into_iter()
                    .collect(),
                silent: false,
            })
        }
    }
}

/// What the reader needs to know about one lease to read its next order.
pub struct Target<'a> {
    pub identity: AgentIdentity,
    pub lease_id: u64,
    pub volume_id: [u8; 32],
    /// The tenant key the record's binding holds (the caller checks the same key).
    pub tenant_key: &'a [u8],
    /// The ledger's last sequence for this lease, if any.
    pub last_sequence: Option<u64>,
    /// The finalized block height the order is judged at.
    pub now_block: u64,
    /// The lowest sequence the mailbox still holds (see [`OrderMailbox::lowest`]). Only a place
    /// to start the scan after a long outage: the scan never starts below the ledger's next
    /// sequence, and the ledger is not moved by it.
    pub lowest_held: Option<u64>,
}

/// What one position of the mailbox holds, as far as the reader can tell.
#[derive(Debug, PartialEq, Eq)]
enum Position {
    /// A valid order the caller will accept on its order checks.
    Order(Box<SnapshotOrder>),
    /// Nothing there. A position may be written later, so it is not dead.
    Absent,
    /// Something that does not open, decode, match or verify. The mailbox host could have put
    /// it there and may replace it, so it never moves the ledger; the scan steps over it.
    Skip,
    /// Validly signed by the lease's tenant and expired at the finalized head. An expired order
    /// can never run again, because the head only moves forward, so the ledger may advance past it.
    Dead,
}

/// What a scan of one lease found: an order to run now, and the sequence the ledger may advance
/// to first. `advance_to` covers only the unbroken run of dead positions from the start.
#[derive(Debug, PartialEq, Eq)]
pub struct Scan {
    pub order: Option<SnapshotOrder>,
    pub advance_to: Option<u64>,
}

/// One position and its checks. A read that fails is an error; anything else is a
/// `Position`.
/// Judges every envelope the mailboxes hold at a position. A valid order wins. A position that
/// holds only expired signed orders is dead. Anything else that a mailbox holds there is skipped,
/// so one damaged reply never hides another mailbox's good one. No envelope at all is absent.
/// A mailbox that did not answer may hold the order, so without a valid or expired signed order
/// the position is a transport error: the scan stops rather than passing it.
async fn check_position<F: OrderFetch>(
    mailbox: &F,
    key: &PrivateKey,
    t: &Target<'_>,
    sequence: u64,
    deadline: Instant,
) -> Result<Position, MailboxError> {
    let replies = mailbox.fetch(t.lease_id, sequence, deadline).await?;
    if replies.bodies.is_empty() {
        // A mailbox that did not answer may hold the order, so the position is not absent.
        return if replies.silent {
            Err(MailboxError::Transport)
        } else {
            Ok(Position::Absent)
        };
    }
    let mut dead = false;
    for envelope in &replies.bodies {
        match judge(key, t, sequence, envelope) {
            Position::Order(order) => return Ok(Position::Order(order)),
            Position::Dead => dead = true,
            Position::Absent | Position::Skip => {}
        }
    }
    // A signed, expired order is dead whatever a silent mailbox holds. Without one, a silent
    // mailbox may hold a valid order here, so the lease's scan stops instead of passing this
    // position (the ledger does not move).
    if dead {
        return Ok(Position::Dead);
    }
    if replies.silent {
        return Err(MailboxError::Transport);
    }
    Ok(Position::Skip)
}

/// Judges one envelope a mailbox held at a position: an order the caller accepts, a signed
/// order that has expired, or something to skip.
fn judge(key: &PrivateKey, t: &Target<'_>, sequence: u64, envelope_bytes: &[u8]) -> Position {
    let info = envelope::info(&t.identity.chain_genesis, t.lease_id, sequence);
    let Ok(plain) = envelope::open(key, &info, envelope_bytes) else {
        return Position::Skip;
    };
    let Ok(decoded) = order::decode(&plain) else {
        return Position::Skip;
    };
    if decoded.sequence != sequence || decoded.lease_id != t.lease_id {
        return Position::Skip;
    }
    let expected = Expected {
        chain_genesis: t.identity.chain_genesis,
        provider_id: t.identity.provider_id,
        lease_id: t.lease_id,
        volume_id: t.volume_id,
        lease_tenant_key: t.tenant_key,
        now_block: t.now_block,
    };
    match verify_order(&decoded, &expected) {
        Ok(()) => {}
        // Expiry is checked after the tenant, target and consistency checks, so an expired
        // order here already passed them; its signature decides whether it is dead.
        Err(OrderError::Expired { .. }) => {
            return if order::signature_is_valid(&decoded, t.tenant_key) {
                Position::Dead
            } else {
                Position::Skip
            };
        }
        Err(_) => return Position::Skip,
    }
    // The pass refuses any mode but CRASH_CONSISTENT (run.rs) before it records a sequence.
    if decoded.consistency != order::CONSISTENCY_CRASH {
        return Position::Skip;
    }
    // the pass opens the wrapper after the interval is spent; an order whose wrapper the
    // provider cannot open is skipped here instead.
    // SR4: the DEK opened for this check is wiped at once; the pass opens its own copy later.
    match run::unwrap_dek(key, &decoded) {
        Ok(mut dek) => zeroize::Zeroize::zeroize(&mut dek),
        Err(_) => return Position::Skip,
    }
    Position::Order(Box::new(decoded))
}

/// Scans one lease from its next sequence, spending at most `budget` fetches. Absent and
/// skipped positions count against [`MAX_LOOKAHEAD`]; dead positions do not, so a run of
/// expired orders can be passed, but the fetch budget still bounds them. A read that fails
/// stops the scan with an error.
async fn scan<F: OrderFetch>(
    mailbox: &F,
    key: &PrivateKey,
    t: &Target<'_>,
    budget: usize,
    deadline: Instant,
) -> (Result<Scan, MailboxError>, usize) {
    // SR3: the start is checked, never saturated: after u64::MAX nothing can follow, and the
    // scan must not fetch a sequence at or below the ledger's last.
    let mut sequence = match t.last_sequence {
        None => 1,
        Some(last) => match last.checked_add(1) {
            Some(next) => next,
            None => {
                return (
                    Ok(Scan {
                        order: None,
                        advance_to: None,
                    }),
                    0,
                )
            }
        },
    };
    // The mailbox's lowest held sequence can only move the start up, never below the ledger.
    if let Some(low) = t.lowest_held {
        sequence = sequence.max(low);
    }
    let mut used = 0usize;
    let mut stepped = 0u64;
    let mut dead_through: Option<u64> = None;
    let mut unbroken = true;
    let mut dead = 0u64;
    while used < budget && stepped < MAX_LOOKAHEAD && dead < MAX_DEAD_PER_PASS {
        used += 1;
        match check_position(mailbox, key, t, sequence, deadline).await {
            Err(e) => return (Err(e), used),
            Ok(Position::Order(order)) => {
                return (
                    Ok(Scan {
                        order: Some(*order),
                        advance_to: dead_through,
                    }),
                    used,
                )
            }
            Ok(Position::Dead) => {
                dead += 1;
                if unbroken {
                    dead_through = Some(sequence);
                }
            }
            Ok(Position::Absent) | Ok(Position::Skip) => {
                unbroken = false;
                stepped += 1;
            }
        }
        match sequence.checked_add(1) {
            Some(next) => sequence = next,
            None => break,
        }
    }
    (
        Ok(Scan {
            order: None,
            advance_to: dead_through,
        }),
        used,
    )
}

/// The next order of one lease (and the sequence the ledger may advance to first).
pub async fn read_next_order<F: OrderFetch>(
    mailbox: &F,
    key: &PrivateKey,
    t: &Target<'_>,
    deadline: Instant,
) -> Result<Scan, MailboxError> {
    scan(mailbox, key, t, usize::MAX, deadline).await.0
}

/// One round over several leases, at most [`MAX_FETCHES_PER_ROUND`] fetches in all, and one
/// deadline for the round. The round starts at `start` and wraps: the caller
/// advances `start` each round, so no lease is always the last one read. Each lease's result
/// is its own; a lease that does not fit in the budget is not read this round.
pub async fn read_round<F: OrderFetch>(
    mailbox: &F,
    key: &PrivateKey,
    targets: &[Target<'_>],
    start: usize,
    deadline: Instant,
) -> Vec<(u64, Result<Scan, MailboxError>)> {
    if targets.is_empty() {
        return Vec::new();
    }
    let mut budget = MAX_FETCHES_PER_ROUND;
    let mut out = Vec::new();
    for i in 0..targets.len() {
        if budget == 0 {
            break;
        }
        let t = &targets[(start + i) % targets.len()];
        let (result, used) = scan(mailbox, key, t, budget, deadline).await;
        budget -= used;
        out.push((t.lease_id, result));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::io::{Read, Write};

    /// Runs one async read to completion, for the tests of the reader's logic.
    fn block<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// The reader's next order, blocking. The tests call the reader through these shims.
    fn read_next_order(
        mailbox: &OrderMailbox,
        key: &PrivateKey,
        t: &Target<'_>,
        deadline: Instant,
    ) -> Result<Scan, MailboxError> {
        block(super::read_next_order(mailbox, key, t, deadline))
    }

    /// One round, blocking.
    fn read_round(
        mailbox: &OrderMailbox,
        key: &PrivateKey,
        targets: &[Target<'_>],
        start: usize,
        deadline: Instant,
    ) -> Vec<(u64, Result<Scan, MailboxError>)> {
        block(super::read_round(mailbox, key, targets, start, deadline))
    }
    use super::*;
    use crate::ledger::{FileLedger, ReplayLedger};
    use crate::order::{check_replay, OrderError, ORDER_CONTEXT};
    use agent_chain::hybridkem;
    use agent_core::composite::{CompositeKeyPair, ParamSet};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    const GENESIS: [u8; 32] = [1; 32];
    const PROVIDER: [u8; 32] = [2; 32];
    const VOLUME: [u8; 32] = [4; 32];
    const NOW: u64 = 1_000;

    /// One fixed provider key for the tests: the DEK wrapper of every order is sealed to it.
    fn provider() -> (agent_chain::hybridkem::PublicKey, PrivateKey) {
        let private = hybridkem::PrivateKey::from_seed(&[42u8; 32]).unwrap();
        (private.public_key(), private)
    }

    fn identity() -> AgentIdentity {
        AgentIdentity {
            chain_genesis: GENESIS,
            provider_id: PROVIDER,
        }
    }

    /// An order signed by `tenant`, for `lease`/`sequence`, expiring at `expires`.
    fn signed(tenant: &CompositeKeyPair, lease: u64, sequence: u64, expires: u64) -> SnapshotOrder {
        let (public, _) = provider();
        let wrapper = hybridkem::seal(
            &public,
            &order::dek_wrap_info(&GENESIS, lease, &VOLUME, &[9; 32]),
            &[7u8; 32],
        )
        .unwrap();
        let mut o = SnapshotOrder {
            chain_genesis: GENESIS,
            provider_id: PROVIDER,
            lease_id: lease,
            volume_id: VOLUME,
            snapshot_id: [9; 32],
            sequence,
            consistency: order::CONSISTENCY_CRASH,
            expires_at_block: expires,
            dek_wrapper: wrapper,
            tenant_public_key: tenant.public_key(),
            signature: Vec::new(),
        };
        o.signature = tenant.sign(ORDER_CONTEXT, &o.signed_message()).unwrap();
        o
    }

    fn live_order(tenant: &CompositeKeyPair, lease: u64, sequence: u64) -> SnapshotOrder {
        signed(tenant, lease, sequence, NOW + 500)
    }

    /// Seals `plain` to the provider's public key under `info_sequence`'s info.
    fn seal(
        public: &hybridkem::PublicKey,
        lease: u64,
        info_sequence: u64,
        plain: &[u8],
    ) -> Vec<u8> {
        let info = envelope::info(&GENESIS, lease, info_sequence);
        hybridkem::seal(public, &info, plain).unwrap()
    }

    fn sealed_order(public: &hybridkem::PublicKey, o: &SnapshotOrder) -> Vec<u8> {
        seal(public, o.lease_id, o.sequence, &order::encode(o))
    }

    /// A server that answers one request per reply, in order, and reports each request line.
    fn server(replies: Vec<Vec<u8>>) -> (SocketAddr, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for reply in replies {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut req = Vec::new();
                let mut byte = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    req.push(byte[0]);
                }
                let line = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let _ = tx.send(line);
                let _ = stream.write_all(&reply);
            }
        });
        (addr, rx)
    }

    fn ok(body: &[u8]) -> Vec<u8> {
        let mut out =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn not_found() -> Vec<u8> {
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
    }

    fn mailbox(addr: SocketAddr) -> OrderMailbox {
        OrderMailbox::new(addr, "mailbox.test", "/v1/", Duration::from_secs(5))
    }

    /// A read with a generous deadline; the deadline tests call the reader directly.
    fn read_next_order_by(
        m: &OrderMailbox,
        k: &PrivateKey,
        t: &Target<'_>,
    ) -> Result<Option<SnapshotOrder>, MailboxError> {
        read_next_order(m, k, t, Instant::now() + Duration::from_secs(10)).map(|s| s.order)
    }

    fn target(key: &[u8], last: Option<u64>) -> Target<'_> {
        Target {
            identity: identity(),
            lease_id: 7,
            volume_id: VOLUME,
            tenant_key: key,
            last_sequence: last,
            now_block: NOW,
            lowest_held: None,
        }
    }

    #[test]
    fn the_next_order_is_fetched_by_sequence_checked_and_returned() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 1)))]);
        let key = tenant.public_key();
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .expect("an order");
        assert_eq!(got.sequence, 1);
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/1 HTTP/1.1"
        );
    }

    #[test]
    fn the_window_starts_after_the_last_recorded_sequence() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 6)))]);
        let key = tenant.public_key();
        read_next_order_by(&mailbox(addr), &private, &target(&key, Some(5))).unwrap();
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/6 HTTP/1.1"
        );
    }

    #[test]
    fn a_missing_window_is_none_and_costs_at_most_the_window() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (_public, private) = provider();
        let (addr, requests) = server(vec![not_found(); MAX_LOOKAHEAD as usize]);
        let key = tenant.public_key();
        assert_eq!(
            read_next_order_by(&mailbox(addr), &private, &target(&key, None)),
            Ok(None)
        );
        for n in 1..=MAX_LOOKAHEAD {
            assert_eq!(
                requests.recv().unwrap(),
                format!("GET /v1/snapshot-orders/7/{n} HTTP/1.1")
            );
        }
    }

    #[test]
    fn an_expired_order_at_the_next_sequence_does_not_hold_the_lease() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let expired = signed(&tenant, 7, 1, NOW - 1);
        let valid = live_order(&tenant, 7, 2);
        let (addr, requests) = server(vec![
            ok(&sealed_order(&public, &expired)),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .expect("the valid order past the expired one");
        assert_eq!(got.sequence, 2);
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/1 HTTP/1.1"
        );
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/2 HTTP/1.1"
        );
    }

    #[test]
    fn the_lowest_held_hint_starts_the_scan_above_the_ledger_only() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let key = tenant.public_key();
        // Hint above the ledger's next sequence (after an outage): the scan starts at the hint.
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 9)))]);
        let t = Target {
            lowest_held: Some(9),
            ..target(&key, Some(5))
        };
        read_next_order_by(&mailbox(addr), &private, &t).unwrap();
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/9 HTTP/1.1"
        );
        // Hint below the ledger's next sequence: ignored, the ledger position stands.
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 6)))]);
        let t = Target {
            lowest_held: Some(2),
            ..target(&key, Some(5))
        };
        read_next_order_by(&mailbox(addr), &private, &t).unwrap();
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/6 HTTP/1.1"
        );
    }

    #[test]
    fn the_mailbox_reports_its_lowest_held_sequence_or_none() {
        let deadline = || Instant::now() + Duration::from_secs(10);
        let (addr, requests) = server(vec![ok(b"5"), not_found()]);
        assert_eq!(mailbox(addr).lowest(7, deadline()), Ok(Some(5)));
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7 HTTP/1.1"
        );
        let (addr, _requests) = server(vec![not_found()]);
        assert_eq!(mailbox(addr).lowest(7, deadline()), Ok(None));
        let (addr, _requests) = server(vec![ok(b"five")]);
        assert_eq!(
            mailbox(addr).lowest(7, deadline()),
            Err(MailboxError::BadReply)
        );
    }

    #[test]
    fn a_dead_sequence_is_not_read_again_once_the_scan_has_advanced_past_it() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let key = tenant.public_key();
        let expired = signed(&tenant, 7, 1, NOW - 1);
        let mut round_one = vec![ok(&sealed_order(&public, &expired))];
        round_one.extend(vec![not_found(); MAX_LOOKAHEAD as usize]);
        let (addr, _r) = server(round_one);
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            got,
            Scan {
                order: None,
                advance_to: Some(1)
            }
        );
        // SR1: a sequence carries one order forever. The caller records the advance, so the
        // next scan starts past sequence 1 and never asks for it again; a new order the tenant
        // might write at 1 is not read, and the lease goes on at 2.
        let (addr, requests) = server(vec![not_found(); MAX_LOOKAHEAD as usize]);
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, Some(1))).unwrap();
        assert_eq!(got, None);
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/2 HTTP/1.1"
        );
    }

    #[test]
    fn an_entry_sealed_for_another_sequence_is_skipped() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let wrong = seal(&public, 7, 2, &order::encode(&live_order(&tenant, 7, 1)));
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![ok(&wrong), ok(&sealed_order(&public, &valid))]);
        let key = tenant.public_key();
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    /// The envelopes the mailboxes hold at the position, and whether one of them did not answer,
    /// as the channel reports them.
    struct Held {
        bodies: Vec<Vec<u8>>,
        silent: bool,
    }

    impl Held {
        fn answered(bodies: Vec<Vec<u8>>) -> Self {
            Held {
                bodies,
                silent: false,
            }
        }
    }

    impl OrderFetch for Held {
        async fn fetch(
            &self,
            _lease_id: u64,
            _sequence: u64,
            _deadline: Instant,
        ) -> Result<agent_chain::order_channel::Replies, MailboxError> {
            Ok(agent_chain::order_channel::Replies {
                bodies: self.bodies.clone(),
                silent: self.silent,
            })
        }
    }

    #[test]
    fn a_damaged_envelope_from_one_mailbox_does_not_hide_the_order_from_another() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let valid = live_order(&tenant, 7, 1);
        let held = Held::answered(vec![
            b"damaged envelope".to_vec(),
            sealed_order(&public, &valid),
        ]);
        let key = tenant.public_key();
        let got = block(super::read_next_order(
            &held,
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        ))
        .unwrap()
        .order
        .unwrap();
        assert_eq!(got.sequence, 1);
    }

    #[test]
    fn a_silent_mailbox_beside_a_damaged_reply_stops_the_scan_instead_of_passing_the_position() {
        // The silent mailbox may hold the order at sequence 1. Passing that position for the
        // damaged reply would let a later sequence run ahead of it.
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (_public, private) = provider();
        let held = Held {
            bodies: vec![b"damaged envelope".to_vec()],
            silent: true,
        };
        let key = tenant.public_key();
        let got = block(super::read_next_order(
            &held,
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        ));
        assert!(matches!(got, Err(MailboxError::Transport)), "got {got:?}");
    }

    #[test]
    fn a_silent_mailbox_alone_stops_the_scan() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (_public, private) = provider();
        let held = Held {
            bodies: Vec::new(),
            silent: true,
        };
        let key = tenant.public_key();
        let got = block(super::read_next_order(
            &held,
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        ));
        assert!(matches!(got, Err(MailboxError::Transport)), "got {got:?}");
    }

    #[test]
    fn a_valid_order_beside_a_silent_mailbox_is_still_read() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let valid = live_order(&tenant, 7, 1);
        let held = Held {
            bodies: vec![sealed_order(&public, &valid)],
            silent: true,
        };
        let key = tenant.public_key();
        let got = block(super::read_next_order(
            &held,
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        ))
        .unwrap()
        .order
        .unwrap();
        assert_eq!(got.sequence, 1);
    }

    #[test]
    fn a_forged_order_signed_by_another_key_is_skipped() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let forger = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let mut forged = live_order(&forger, 7, 1);
        forged.tenant_public_key = tenant.public_key();
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![
            ok(&sealed_order(&public, &forged)),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn an_order_in_the_wrong_consistency_mode_is_skipped() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let mut quiesced = live_order(&tenant, 7, 1);
        quiesced.consistency = order::CONSISTENCY_QUIESCED;
        quiesced.signature = tenant
            .sign(ORDER_CONTEXT, &quiesced.signed_message())
            .unwrap();
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![
            ok(&sealed_order(&public, &quiesced)),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn a_404_is_definitive_and_the_scan_goes_on_to_the_next_sequence() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![not_found(), ok(&sealed_order(&public, &valid))]);
        let key = tenant.public_key();
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn a_bad_reply_stops_the_lease_for_the_round_and_nothing_above_is_read() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let valid = live_order(&tenant, 7, 2);
        let (addr, requests) = server(vec![
            b"garbage with no head end".to_vec(),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        assert_eq!(
            read_next_order_by(&mailbox(addr), &private, &target(&key, None)),
            Err(MailboxError::BadReply)
        );
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/1 HTTP/1.1"
        );
        assert!(
            requests.recv_timeout(Duration::from_millis(300)).is_err(),
            "sequence 2 must not be asked for past a position that could not be read"
        );
    }

    #[test]
    fn a_refused_connection_stops_the_lease_for_the_round() {
        // Bind and drop a listener so the port is closed.
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let (_public, private) = provider();
        let key = [0u8; 1984];
        assert_eq!(
            read_next_order_by(&mailbox(addr), &private, &target(&key, None)),
            Err(MailboxError::Transport)
        );
    }

    #[test]
    fn one_lease_that_cannot_be_read_does_not_stop_the_next_lease_in_the_round() {
        let (_public, private) = provider();
        let (addr, _r) = server({
            let mut replies = vec![b"garbage".to_vec()];
            replies.extend(vec![not_found(); MAX_LOOKAHEAD as usize]);
            replies
        });
        let key = [0u8; 1984];
        let targets = vec![
            Target {
                lease_id: 1,
                ..target(&key, None)
            },
            Target {
                lease_id: 2,
                ..target(&key, None)
            },
        ];
        let results = read_round(
            &mailbox(addr),
            &private,
            &targets,
            0,
            Instant::now() + Duration::from_secs(10),
        );
        assert_eq!(results.len(), 2);
        assert_eq!(results[0], (1, Err(MailboxError::BadReply)));
        assert_eq!(
            results[1],
            (
                2,
                Ok(Scan {
                    order: None,
                    advance_to: None
                })
            )
        );
    }

    #[test]
    fn an_oversize_body_is_refused() {
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_ENVELOPE + 1
        )
        .into_bytes();
        assert_eq!(parse_reply(&reply), Err(MailboxError::BadReply));
    }

    #[test]
    fn a_length_that_does_not_match_the_body_is_refused() {
        assert_eq!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort"),
            Err(MailboxError::BadReply)
        );
    }

    #[test]
    fn a_silent_mailbox_times_out_instead_of_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let _held = listener.accept();
            thread::sleep(Duration::from_secs(3));
        });
        let (_public, private) = provider();
        let slow = OrderMailbox::new(addr, "mailbox.test", "/v1/", Duration::from_millis(300));
        let key = [0u8; 1984];
        let started = std::time::Instant::now();
        let out = read_next_order_by(&slow, &private, &target(&key, None));
        assert_eq!(out, Err(MailboxError::DeadlineExceeded));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_reply_that_trickles_in_cannot_hold_the_read_past_its_deadline() {
        // one byte every 150 ms never times out a per-read timeout, but the deadline binds.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(150));
                    if stream.write_all(b"x").is_err() {
                        return;
                    }
                }
            }
        });
        let (_public, private) = provider();
        let key = [0u8; 1984];
        let started = std::time::Instant::now();
        let deadline = Instant::now() + Duration::from_millis(400);
        let out = read_next_order(&mailbox(addr), &private, &target(&key, None), deadline);
        assert_eq!(out, Err(MailboxError::DeadlineExceeded));
        assert!(started.elapsed() < Duration::from_millis(1500));
    }

    #[test]
    fn a_read_past_its_deadline_makes_no_request() {
        let (_public, private) = provider();
        let key = [0u8; 1984];
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let past = Instant::now() - Duration::from_millis(1);
        let out = read_next_order(&mailbox(addr), &private, &target(&key, None), past);
        assert_eq!(out, Err(MailboxError::DeadlineExceeded));
    }

    #[test]
    fn the_round_start_rotates_so_no_lease_is_always_last() {
        let (_public, private) = provider();
        let (addr, _r) = server(vec![not_found(); 3 * MAX_FETCHES_PER_ROUND]);
        let key = [0u8; 1984];
        let targets: Vec<Target<'_>> = (0..10u64)
            .map(|lease_id| Target {
                lease_id,
                ..target(&key, None)
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut seen = std::collections::BTreeSet::new();
        for start in [0usize, 4, 8] {
            let round = read_round(&mailbox(addr), &private, &targets, start, deadline);
            assert_eq!(round.len(), MAX_FETCHES_PER_ROUND / MAX_LOOKAHEAD as usize);
            seen.extend(round.iter().map(|(lease, _)| *lease));
        }
        assert_eq!(
            seen.len(),
            10,
            "three rounds from rotating starts read every lease"
        );
    }

    #[test]
    fn an_order_whose_wrapper_the_provider_cannot_open_is_skipped() {
        // the wrapper is sealed to another key, so the pass could not open it. The reader
        // skips it, and the next sequence is read.
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let (other_public, _other) = hybridkem::generate_keypair().unwrap();
        let mut unwrappable = live_order(&tenant, 7, 1);
        unwrappable.dek_wrapper = hybridkem::seal(
            &other_public,
            &order::dek_wrap_info(&GENESIS, 7, &VOLUME, &unwrappable.snapshot_id),
            &[7u8; 32],
        )
        .unwrap();
        unwrappable.signature = tenant
            .sign(ORDER_CONTEXT, &unwrappable.signed_message())
            .unwrap();
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![
            ok(&sealed_order(&public, &unwrappable)),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order_by(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn one_round_makes_at_most_the_fetch_cap_across_all_leases() {
        let (_public, private) = provider();
        let (addr, _r) = server(vec![not_found(); MAX_FETCHES_PER_ROUND]);
        let key = [0u8; 1984];
        let targets: Vec<Target<'_>> = (1..=10u64)
            .map(|lease_id| Target {
                lease_id,
                ..target(&key, None)
            })
            .collect();
        let results = read_round(
            &mailbox(addr),
            &private,
            &targets,
            0,
            Instant::now() + Duration::from_secs(10),
        );
        assert_eq!(
            results.len(),
            MAX_FETCHES_PER_ROUND / MAX_LOOKAHEAD as usize
        );
    }

    fn ok_reply(public: &hybridkem::PublicKey, o: &SnapshotOrder) -> Vec<u8> {
        ok(&sealed_order(public, o))
    }

    #[test]
    fn a_run_of_expired_orders_from_the_start_advances_the_ledger_past_them() {
        // positions 1 and 2 are validly signed and expired, 3 is live.
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let (addr, _r) = server(vec![
            ok_reply(&public, &signed(&tenant, 7, 1, NOW - 2)),
            ok_reply(&public, &signed(&tenant, 7, 2, NOW - 1)),
            ok_reply(&public, &live_order(&tenant, 7, 3)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(got.order.unwrap().sequence, 3);
        assert_eq!(got.advance_to, Some(2));
    }

    #[test]
    fn a_dead_run_does_not_count_against_the_step_over_limit() {
        // More expired positions than MAX_LOOKAHEAD, then a live one: the live one is read.
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let dead = MAX_LOOKAHEAD + 2;
        let mut replies: Vec<Vec<u8>> = (1..=dead)
            .map(|n| ok_reply(&public, &signed(&tenant, 7, n, NOW - 1)))
            .collect();
        replies.push(ok_reply(&public, &live_order(&tenant, 7, dead + 1)));
        let (addr, _r) = server(replies);
        let key = tenant.public_key();
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(got.order.unwrap().sequence, dead + 1);
        assert_eq!(got.advance_to, Some(dead));
    }

    #[test]
    fn a_long_run_of_dead_positions_is_bounded_per_pass() {
        // More dead positions than MAX_DEAD_PER_PASS: the pass stops after the bound, advances the
        // ledger to the last dead position it passed, and reads nothing above it.
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let total = MAX_DEAD_PER_PASS + 4;
        let replies: Vec<Vec<u8>> = (1..=total)
            .map(|n| ok_reply(&public, &signed(&tenant, 7, n, NOW - 1)))
            .collect();
        let (addr, requests) = server(replies);
        let key = tenant.public_key();
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            got,
            Scan {
                order: None,
                advance_to: Some(MAX_DEAD_PER_PASS)
            }
        );
        let asked = (1..=total)
            .take_while(|_| requests.recv_timeout(Duration::from_millis(200)).is_ok())
            .count() as u64;
        assert_eq!(
            asked, MAX_DEAD_PER_PASS,
            "no position above the bound is asked for"
        );
    }

    #[test]
    fn a_gap_breaks_the_dead_run_so_the_ledger_does_not_pass_a_live_position() {
        // Position 2 is absent (it may still be written): the ledger may advance to 1 only.
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let (addr, _r) = server(vec![
            ok_reply(&public, &signed(&tenant, 7, 1, NOW - 1)),
            not_found(),
            ok_reply(&public, &signed(&tenant, 7, 3, NOW - 1)),
            not_found(),
            not_found(),
            not_found(),
        ]);
        let key = tenant.public_key();
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            got,
            Scan {
                order: None,
                advance_to: Some(1)
            }
        );
    }

    #[test]
    fn an_expired_entry_with_a_bad_signature_is_skipped_and_never_advances_the_ledger() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let forger = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let mut forged = signed(&forger, 7, 1, NOW - 1);
        forged.tenant_public_key = tenant.public_key();
        let (addr, _r) = server(vec![
            ok_reply(&public, &forged),
            ok_reply(&public, &live_order(&tenant, 7, 2)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(got.order.unwrap().sequence, 2);
        assert_eq!(got.advance_to, None);
    }

    #[test]
    fn an_unopenable_entry_is_stepped_over_without_advancing_the_ledger() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let (addr, _r) = server(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nxxxxx".to_vec(),
            ok_reply(&public, &live_order(&tenant, 7, 2)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(got.order.unwrap().sequence, 2);
        assert_eq!(got.advance_to, None);
    }

    #[test]
    fn the_step_over_limit_stops_a_scan_of_garbage() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let mut replies: Vec<Vec<u8>> =
            (0..MAX_LOOKAHEAD).map(|_| ok(b"not an envelope")).collect();
        replies.push(ok_reply(
            &public,
            &live_order(&tenant, 7, MAX_LOOKAHEAD + 1),
        ));
        let (addr, requests) = server(replies);
        let key = tenant.public_key();
        let got = read_next_order(
            &mailbox(addr),
            &private,
            &target(&key, None),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            got,
            Scan {
                order: None,
                advance_to: None
            }
        );
        for n in 1..=MAX_LOOKAHEAD {
            assert_eq!(
                requests.recv().unwrap(),
                format!("GET /v1/snapshot-orders/7/{n} HTTP/1.1")
            );
        }
    }

    #[test]
    fn an_unreadable_position_stops_the_lease_and_advances_nothing() {
        // a bad reply at 1 stops the scan; a dead entry above it is not reached.
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = provider();
        let (addr, requests) = server(vec![
            b"garbage with no head end".to_vec(),
            ok_reply(&public, &signed(&tenant, 7, 2, NOW - 1)),
        ]);
        let key = tenant.public_key();
        assert_eq!(
            read_next_order(
                &mailbox(addr),
                &private,
                &target(&key, None),
                Instant::now() + Duration::from_secs(10)
            ),
            Err(MailboxError::BadReply)
        );
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/1 HTTP/1.1"
        );
        assert!(requests.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn the_replay_rule_holds_across_a_restart_and_skipped_sequences_stay_closed() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("order-mailbox-restart-{nanos}"));
        {
            let mut ledger = FileLedger::open(&path).unwrap();
            ledger.record(7, 2).unwrap();
        }
        let restarted = FileLedger::open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        assert_eq!(
            check_replay(&restarted, &live_order(&tenant, 7, 1)),
            Err(OrderError::Replay { got: 1, last: 2 })
        );
        assert_eq!(
            check_replay(&restarted, &live_order(&tenant, 7, 2)),
            Err(OrderError::Replay { got: 2, last: 2 })
        );
        assert!(check_replay(&restarted, &live_order(&tenant, 7, 3)).is_ok());
    }
}
