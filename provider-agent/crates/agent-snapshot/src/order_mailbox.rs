//! Reads snapshot orders from the sealed mailbox (ADR-057 Amendment 4; the proposal in
//! /mnt/project-files/snapshot/order-mailbox-proposal.md).
//!
//! An order is fetched by lease and sequence: `GET <prefix>/snapshot-orders/<lease>/<seq>`.
//! The envelope's HPKE info includes the sequence, so the Agent asks only for the next
//! sequence after the ledger's last one. A hostile mailbox costs at most one bounded
//! request per lease: a timeout, a body cap, and a cap on the fetches of one round.
//! Anything that does not open, decode or match is ignored, never an error that stops
//! the other leases.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use agent_chain::hybridkem::PrivateKey;

use crate::envelope;
use crate::order::{self, SnapshotOrder};

/// The largest sealed order accepted from a mailbox.
pub const MAX_ENVELOPE: usize = 64 * 1024;
/// The largest status line and headers accepted.
pub const MAX_HEAD: usize = 8 * 1024;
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
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|_| MailboxError::Transport)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .and_then(|_| stream.set_write_timeout(Some(self.timeout)))
            .map_err(|_| MailboxError::Transport)?;
        let request = format!(
            "GET {}/snapshot-orders/{lease_id}/{sequence} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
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

/// A lease to read, and the last sequence the ledger holds for it.
#[derive(Clone, Copy, Debug)]
pub struct LeaseRead {
    pub lease_id: u64,
    pub last_sequence: Option<u64>,
}

/// The next order of one lease. `Ok(None)`: nothing there, or it does not open,
/// decode or match the lease, the chain and the sequence asked for.
pub fn read_next_order(
    mailbox: &OrderMailbox,
    key: &PrivateKey,
    genesis: &[u8; 32],
    lease: LeaseRead,
) -> Result<Option<SnapshotOrder>, MailboxError> {
    let sequence = lease.last_sequence.map_or(1, |last| last.saturating_add(1));
    let Some(envelope_bytes) = mailbox.fetch(lease.lease_id, sequence)? else {
        return Ok(None);
    };
    let info = envelope::info(genesis, lease.lease_id, sequence);
    let Ok(plain) = envelope::open(key, &info, &envelope_bytes) else {
        return Ok(None);
    };
    let Ok(decoded) = order::decode(&plain) else {
        return Ok(None);
    };
    if decoded.lease_id != lease.lease_id
        || decoded.sequence != sequence
        || decoded.chain_genesis != *genesis
    {
        return Ok(None);
    }
    Ok(Some(decoded))
}

/// One round over several leases: at most [`MAX_FETCHES_PER_ROUND`] fetches. Each lease's
/// result is its own: one lease's failure does not stop the others.
pub fn read_round(
    mailbox: &OrderMailbox,
    key: &PrivateKey,
    genesis: &[u8; 32],
    leases: &[LeaseRead],
) -> Vec<(u64, Result<Option<SnapshotOrder>, MailboxError>)> {
    leases
        .iter()
        .take(MAX_FETCHES_PER_ROUND)
        .map(|lease| {
            (
                lease.lease_id,
                read_next_order(mailbox, key, genesis, *lease),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{FileLedger, ReplayLedger};
    use crate::order::{check_replay, OrderError};
    use agent_chain::hybridkem;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    const GENESIS: [u8; 32] = [1; 32];

    fn order(lease_id: u64, sequence: u64) -> SnapshotOrder {
        SnapshotOrder {
            chain_genesis: GENESIS,
            provider_id: [2; 32],
            lease_id,
            volume_id: [4; 32],
            snapshot_id: [9; 32],
            sequence,
            consistency: order::CONSISTENCY_CRASH,
            expires_at_block: 1_010,
            dek_wrapper: vec![5; 16],
            tenant_public_key: vec![6; 1984],
            signature: vec![7; 100],
        }
    }

    fn sealed(
        public: &agent_chain::hybridkem::PublicKey,
        lease: u64,
        seq_in_info: u64,
        seq_in_order: u64,
    ) -> Vec<u8> {
        let info = envelope::info(&GENESIS, lease, seq_in_info);
        let plain = order::encode(&order(lease, seq_in_order));
        hybridkem::seal(public, &info, &plain).unwrap()
    }

    /// A server that answers `connections` requests with the given replies, in order,
    /// and reports each request line through the channel.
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

    fn mailbox(addr: SocketAddr, timeout: Duration) -> OrderMailbox {
        OrderMailbox::new(addr, "mailbox.test", "/v1/", timeout)
    }

    #[test]
    fn the_next_order_is_fetched_by_sequence_opened_and_matched() {
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, requests) = server(vec![ok(&sealed(&public, 7, 1, 1))]);
        let got = read_next_order(
            &mailbox(addr, Duration::from_secs(5)),
            &private,
            &GENESIS,
            LeaseRead {
                lease_id: 7,
                last_sequence: None,
            },
        )
        .unwrap()
        .expect("an order");
        assert_eq!(got.sequence, 1);
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/1 HTTP/1.1"
        );
    }

    #[test]
    fn the_request_asks_for_the_sequence_after_the_last_recorded_one() {
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, requests) = server(vec![ok(&sealed(&public, 7, 6, 6))]);
        read_next_order(
            &mailbox(addr, Duration::from_secs(5)),
            &private,
            &GENESIS,
            LeaseRead {
                lease_id: 7,
                last_sequence: Some(5),
            },
        )
        .unwrap();
        assert_eq!(
            requests.recv().unwrap(),
            "GET /v1/snapshot-orders/7/6 HTTP/1.1"
        );
    }

    #[test]
    fn a_missing_order_is_none() {
        let (_public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, _requests) = server(vec![not_found()]);
        assert_eq!(
            read_next_order(
                &mailbox(addr, Duration::from_secs(5)),
                &private,
                &GENESIS,
                LeaseRead {
                    lease_id: 7,
                    last_sequence: None
                }
            ),
            Ok(None)
        );
    }

    #[test]
    fn an_order_sealed_for_another_sequence_is_ignored() {
        let (public, private) = hybridkem::generate_keypair().unwrap();
        let (addr, _requests) = server(vec![ok(&sealed(&public, 7, 2, 1))]);
        assert_eq!(
            read_next_order(
                &mailbox(addr, Duration::from_secs(5)),
                &private,
                &GENESIS,
                LeaseRead {
                    lease_id: 7,
                    last_sequence: None
                }
            ),
            Ok(None)
        );
    }

    #[test]
    fn an_order_for_another_lease_inside_the_envelope_is_ignored() {
        let (public, private) = hybridkem::generate_keypair().unwrap();
        // Sealed under lease 7's info, but the order inside names lease 8.
        let info = envelope::info(&GENESIS, 7, 1);
        let plain = order::encode(&order(8, 1));
        let body = hybridkem::seal(&public, &info, &plain).unwrap();
        let (addr, _requests) = server(vec![ok(&body)]);
        assert_eq!(
            read_next_order(
                &mailbox(addr, Duration::from_secs(5)),
                &private,
                &GENESIS,
                LeaseRead {
                    lease_id: 7,
                    last_sequence: None
                }
            ),
            Ok(None)
        );
    }

    #[test]
    fn an_oversize_body_is_refused() {
        let (_public, private) = hybridkem::generate_keypair().unwrap();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_ENVELOPE + 1
        )
        .into_bytes();
        let (addr, _requests) = server(vec![reply]);
        assert_eq!(
            read_next_order(
                &mailbox(addr, Duration::from_secs(5)),
                &private,
                &GENESIS,
                LeaseRead {
                    lease_id: 7,
                    last_sequence: None
                }
            ),
            Err(MailboxError::Transport).or(Err(MailboxError::BadReply))
        );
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
        let started = std::time::Instant::now();
        let out = read_next_order(
            &mailbox(addr, Duration::from_millis(300)),
            &private,
            &GENESIS,
            LeaseRead {
                lease_id: 7,
                last_sequence: None,
            },
        );
        assert_eq!(out, Err(MailboxError::Transport));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn one_round_makes_at_most_the_fetch_cap() {
        let (_public, private) = hybridkem::generate_keypair().unwrap();
        let replies = vec![not_found(); MAX_FETCHES_PER_ROUND];
        let (addr, _requests) = server(replies);
        let leases: Vec<LeaseRead> = (1..=(MAX_FETCHES_PER_ROUND as u64 + 4))
            .map(|lease_id| LeaseRead {
                lease_id,
                last_sequence: None,
            })
            .collect();
        let results = read_round(
            &mailbox(addr, Duration::from_secs(5)),
            &private,
            &GENESIS,
            &leases,
        );
        assert_eq!(results.len(), MAX_FETCHES_PER_ROUND);
        assert!(results.iter().all(|(_, r)| *r == Ok(None)));
    }

    #[test]
    fn the_replay_rule_holds_across_a_restart() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("order-mailbox-restart-{nanos}"));
        {
            let mut ledger = FileLedger::open(&path).unwrap();
            ledger.record(7, 5).unwrap();
        }
        // A new process reopens the same ledger file.
        let restarted = FileLedger::open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            check_replay(&restarted, &order(7, 5)),
            Err(OrderError::Replay { got: 5, last: 5 })
        );
        assert!(check_replay(&restarted, &order(7, 6)).is_ok());
    }
}
