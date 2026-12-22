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
//! client when it signs, not here.
//!
//! A hostile mailbox costs at most a timeout and a body cap per fetch, and at most
//! [`MAX_FETCHES_PER_ROUND`] fetches per round.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use agent_chain::hybridkem::PrivateKey;

use crate::caller::AgentIdentity;
use crate::envelope;
use crate::order::{self, verify_order, Expected, SnapshotOrder};

/// The largest sealed order accepted from a mailbox.
pub const MAX_ENVELOPE: usize = 64 * 1024;
/// The largest status line and headers accepted.
pub const MAX_HEAD: usize = 8 * 1024;
/// How many sequences past the ledger's last one one lease's read looks at. A tenant that
/// writes its next order again at a sequence the reader skipped is read on the next round.
pub const MAX_LOOKAHEAD: u64 = 4;
/// Fetches one round may make, across every lease. A round stops at this count.
pub const MAX_FETCHES_PER_ROUND: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum MailboxError {
    /// The connection, the write, the read or the timeout failed.
    Transport,
    /// The reply is not a 200 or 404 with an exact, bounded body.
    BadReply,
}

/// One mailbox endpoint: the address, the Host header, the path prefix and a timeout.
pub struct OrderMailbox {
    addr: SocketAddr,
    host_header: String,
    path_prefix: String,
    timeout: Duration,
}

impl OrderMailbox {
    pub fn new(addr: SocketAddr, host_header: &str, path_prefix: &str, timeout: Duration) -> Self {
        Self {
            addr,
            host_header: host_header.to_string(),
            path_prefix: path_prefix.trim_end_matches('/').to_string(),
            timeout,
        }
    }

    /// The sealed envelope at `lease_id`/`sequence`, or `None` when there is none.
    pub fn fetch(&self, lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, MailboxError> {
        self.get(&format!("/snapshot-orders/{lease_id}/{sequence}"))
    }

    /// The lowest sequence the mailbox holds for `lease_id`, or `None` when it holds none.
    /// The mailbox is not trusted for this: the caller uses it only as a scan start.
    pub fn lowest(&self, lease_id: u64) -> Result<Option<u64>, MailboxError> {
        let Some(body) = self.get(&format!("/snapshot-orders/{lease_id}"))? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&body).map_err(|_| MailboxError::BadReply)?;
        text.parse::<u64>()
            .map(Some)
            .map_err(|_| MailboxError::BadReply)
    }

    /// One GET of `path` under the mailbox's prefix; a 404 is `None`.
    fn get(&self, path: &str) -> Result<Option<Vec<u8>>, MailboxError> {
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|_| MailboxError::Transport)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .and_then(|_| stream.set_write_timeout(Some(self.timeout)))
            .map_err(|_| MailboxError::Transport)?;
        let request = format!(
            "GET {}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.path_prefix, self.host_header
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|_| MailboxError::Transport)?;
        let limit = (MAX_HEAD + MAX_ENVELOPE + 1) as u64;
        let mut raw = Vec::new();
        stream
            .take(limit)
            .read_to_end(&mut raw)
            .map_err(|_| MailboxError::Transport)?;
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
    /// The lowest sequence the mailbox still holds (see [`OrderMailbox::lowest`]). Only a
    /// place to start the scan after a long outage: the scan never starts below the ledger's
    /// next sequence, and the ledger is not moved by it.
    pub lowest_held: Option<u64>,
}

/// One fetch and its checks. `Ok(Some)` is an order the caller will accept on its order
/// checks; `Ok(None)` is anything else at that sequence, which is skipped.
fn check_entry(
    mailbox: &OrderMailbox,
    key: &PrivateKey,
    t: &Target<'_>,
    sequence: u64,
) -> Result<Option<SnapshotOrder>, MailboxError> {
    let Some(envelope_bytes) = mailbox.fetch(t.lease_id, sequence)? else {
        return Ok(None);
    };
    let info = envelope::info(&t.identity.chain_genesis, t.lease_id, sequence);
    let Ok(plain) = envelope::open(key, &info, &envelope_bytes) else {
        return Ok(None);
    };
    let Ok(decoded) = order::decode(&plain) else {
        return Ok(None);
    };
    if decoded.sequence != sequence || decoded.lease_id != t.lease_id {
        return Ok(None);
    }
    // The pass refuses any mode but CRASH_CONSISTENT (run.rs) before it records a sequence,
    // so such an order would hold the lease; the reader skips it, as it skips other refusals.
    if decoded.consistency != order::CONSISTENCY_CRASH {
        return Ok(None);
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
        Ok(()) => Ok(Some(decoded)),
        Err(_) => Ok(None),
    }
}

/// Scans the window for one lease, spending at most `budget` fetches. Returns the first
/// acceptable order and the fetches used. A read that fails stops the scan and is returned
/// as the error (SO1): the position was not read, so a later position is not taken past it.
fn scan(
    mailbox: &OrderMailbox,
    key: &PrivateKey,
    t: &Target<'_>,
    budget: usize,
) -> (Result<Option<SnapshotOrder>, MailboxError>, usize) {
    let next = t.last_sequence.map_or(1, |last| last.saturating_add(1));
    // The hint can only move the start up, never below the ledger's next sequence.
    let first = t.lowest_held.map_or(next, |low| low.max(next));
    let mut used = 0;
    for sequence in first..first.saturating_add(MAX_LOOKAHEAD) {
        if used >= budget {
            break;
        }
        used += 1;
        match check_entry(mailbox, key, t, sequence) {
            Ok(Some(order)) => return (Ok(Some(order)), used),
            Ok(None) => {}
            Err(e) => return (Err(e), used),
        }
    }
    (Ok(None), used)
}

/// The next acceptable order of one lease, within the look-ahead window.
pub fn read_next_order(
    mailbox: &OrderMailbox,
    key: &PrivateKey,
    t: &Target<'_>,
) -> Result<Option<SnapshotOrder>, MailboxError> {
    scan(mailbox, key, t, usize::MAX).0
}

/// One round over several leases, at most [`MAX_FETCHES_PER_ROUND`] fetches in all. Each
/// lease's result is its own. Leases that do not fit in the round's budget are not read.
pub fn read_round(
    mailbox: &OrderMailbox,
    key: &PrivateKey,
    targets: &[Target<'_>],
) -> Vec<(u64, Result<Option<SnapshotOrder>, MailboxError>)> {
    let mut budget = MAX_FETCHES_PER_ROUND;
    let mut out = Vec::new();
    for t in targets {
        if budget == 0 {
            break;
        }
        let (result, used) = scan(mailbox, key, t, budget);
        budget -= used;
        out.push((t.lease_id, result));
    }
    out
}

#[cfg(test)]
mod tests {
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

    fn identity() -> AgentIdentity {
        AgentIdentity {
            chain_genesis: GENESIS,
            provider_id: PROVIDER,
        }
    }

    /// An order signed by `tenant`, for `lease`/`sequence`, expiring at `expires`.
    fn signed(tenant: &CompositeKeyPair, lease: u64, sequence: u64, expires: u64) -> SnapshotOrder {
        let mut o = SnapshotOrder {
            chain_genesis: GENESIS,
            provider_id: PROVIDER,
            lease_id: lease,
            volume_id: VOLUME,
            snapshot_id: [9; 32],
            sequence,
            consistency: order::CONSISTENCY_CRASH,
            expires_at_block: expires,
            dek_wrapper: vec![5; 16],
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
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 1)))]);
        let key = tenant.public_key();
        let got = read_next_order(&mailbox(addr), &private, &target(&key, None))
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
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 6)))]);
        let key = tenant.public_key();
        read_next_order(&mailbox(addr), &private, &target(&key, Some(5))).unwrap();
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/6 HTTP/1.1"
        );
    }

    #[test]
    fn the_lowest_held_hint_starts_the_window_above_the_ledger_only() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let key = tenant.public_key();
        // Hint above the ledger's next sequence (after an outage): the scan starts at the hint.
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 9)))]);
        let t = Target {
            lowest_held: Some(9),
            ..target(&key, Some(5))
        };
        read_next_order(&mailbox(addr), &private, &t).unwrap();
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/9 HTTP/1.1"
        );
        // Hint below the ledger's next sequence: it is ignored, the ledger position stands.
        let (addr, requests) = server(vec![ok(&sealed_order(&public, &live_order(&tenant, 7, 6)))]);
        let t = Target {
            lowest_held: Some(2),
            ..target(&key, Some(5))
        };
        read_next_order(&mailbox(addr), &private, &t).unwrap();
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/6 HTTP/1.1"
        );
    }

    #[test]
    fn the_mailbox_reports_its_lowest_held_sequence_or_none() {
        let (addr, requests) = server(vec![ok(b"5"), not_found()]);
        assert_eq!(mailbox(addr).lowest(7), Ok(Some(5)));
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7 HTTP/1.1"
        );
        let (addr, _requests) = server(vec![not_found()]);
        assert_eq!(mailbox(addr).lowest(7), Ok(None));
        let (addr, _requests) = server(vec![ok(b"five")]);
        assert_eq!(mailbox(addr).lowest(7), Err(MailboxError::BadReply));
    }

    #[test]
    fn a_missing_window_is_none_and_costs_at_most_the_window() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (_public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, requests) = server(vec![not_found(); MAX_LOOKAHEAD as usize]);
        let key = tenant.public_key();
        assert_eq!(
            read_next_order(&mailbox(addr), &private, &target(&key, None)),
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
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let expired = signed(&tenant, 7, 1, NOW - 1);
        let valid = live_order(&tenant, 7, 2);
        let (addr, requests) = server(vec![
            ok(&sealed_order(&public, &expired)),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order(&mailbox(addr), &private, &target(&key, None))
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
    fn a_lease_whose_window_is_only_expired_gets_a_new_order_on_a_later_round() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let key = tenant.public_key();
        let expired = signed(&tenant, 7, 1, NOW - 1);
        let mut round_one = vec![ok(&sealed_order(&public, &expired))];
        round_one.extend(vec![not_found(); MAX_LOOKAHEAD as usize - 1]);
        let (addr, _r) = server(round_one);
        assert_eq!(
            read_next_order(&mailbox(addr), &private, &target(&key, None)),
            Ok(None)
        );
        // The tenant writes a new order at the same sequence; the ledger was not written,
        // so sequence 1 is still free.
        let fresh = live_order(&tenant, 7, 1);
        let (addr, _r) = server(vec![ok(&sealed_order(&public, &fresh))]);
        let got = read_next_order(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .expect("the new order at the same sequence");
        assert_eq!(got.sequence, 1);
    }

    #[test]
    fn an_entry_sealed_for_another_sequence_is_skipped() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let wrong = seal(&public, 7, 2, &order::encode(&live_order(&tenant, 7, 1)));
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![ok(&wrong), ok(&sealed_order(&public, &valid))]);
        let key = tenant.public_key();
        let got = read_next_order(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn a_forged_order_signed_by_another_key_is_skipped() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let forger = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let mut forged = live_order(&forger, 7, 1);
        forged.tenant_public_key = tenant.public_key();
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![
            ok(&sealed_order(&public, &forged)),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        let got = read_next_order(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn an_order_in_the_wrong_consistency_mode_is_skipped() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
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
        let got = read_next_order(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn a_404_is_definitive_and_the_scan_goes_on_to_the_next_sequence() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let valid = live_order(&tenant, 7, 2);
        let (addr, _r) = server(vec![not_found(), ok(&sealed_order(&public, &valid))]);
        let key = tenant.public_key();
        let got = read_next_order(&mailbox(addr), &private, &target(&key, None))
            .unwrap()
            .unwrap();
        assert_eq!(got.sequence, 2);
    }

    #[test]
    fn a_bad_reply_stops_the_lease_for_the_round_and_nothing_above_is_read() {
        let tenant = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let valid = live_order(&tenant, 7, 2);
        let (addr, requests) = server(vec![
            b"garbage with no head end".to_vec(),
            ok(&sealed_order(&public, &valid)),
        ]);
        let key = tenant.public_key();
        assert_eq!(
            read_next_order(&mailbox(addr), &private, &target(&key, None)),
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
        let (_public, private) = hybridkem::generate_keypair().unwrap();
        let key = [0u8; 1984];
        assert_eq!(
            read_next_order(&mailbox(addr), &private, &target(&key, None)),
            Err(MailboxError::Transport)
        );
    }

    #[test]
    fn one_lease_that_cannot_be_read_does_not_stop_the_next_lease_in_the_round() {
        let (_public, private) = hybridkem::generate_keypair().unwrap();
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
        let results = read_round(&mailbox(addr), &private, &targets);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0], (1, Err(MailboxError::BadReply)));
        assert_eq!(results[1], (2, Ok(None)));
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
        let (_public, private) = hybridkem::generate_keypair().unwrap();
        let slow = OrderMailbox::new(addr, "mailbox.test", "/v1/", Duration::from_millis(300));
        let key = [0u8; 1984];
        let started = std::time::Instant::now();
        let out = read_next_order(&slow, &private, &target(&key, None));
        assert_eq!(out, Err(MailboxError::Transport));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn one_round_makes_at_most_the_fetch_cap_across_all_leases() {
        let (_public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, _r) = server(vec![not_found(); MAX_FETCHES_PER_ROUND]);
        let key = [0u8; 1984];
        let targets: Vec<Target<'_>> = (1..=10u64)
            .map(|lease_id| Target {
                lease_id,
                ..target(&key, None)
            })
            .collect();
        let results = read_round(&mailbox(addr), &private, &targets);
        assert_eq!(
            results.len(),
            MAX_FETCHES_PER_ROUND / MAX_LOOKAHEAD as usize
        );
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
