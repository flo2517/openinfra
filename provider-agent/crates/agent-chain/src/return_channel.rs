//! The return channel of the snapshot loop (ADR-057 Amendment 8): one signed return entry sent to
//! every mailbox of its lease, and the mailboxes' answers reduced to what the driver may do with the
//! entry. The channel is the one place that resolves a locator, checks it against the public-address
//! policy and pins the dial, the same as every other mailbox request.
//!
//! The driver keeps an entry until a mailbox takes it. An answer that can change later (a wait for
//! a key rotation to finalize, a lease the mailbox has not seen finalized yet, a full store) is a
//! wait. Only an answer that resending cannot change is a refusal for good: a malformed entry or one
//! past the mailbox's window. A refusal counts only when every mailbox refuses, since another
//! mailbox may still take the entry.

use std::sync::Arc;

use crate::delivery::{bounded_body, Candidate, DeliveryOptions, Mailboxes};
use crate::verifier::ChainVerifier;

/// What one mailbox answered to a return PUT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutAnswer {
    /// The mailbox holds the entry (200 or 204).
    Taken,
    /// The mailbox refuses for good: sending the same entry again cannot change the answer.
    Refused(u16),
    /// The mailbox holds a different entry at this sequence (409): it neither takes this one nor will
    /// take it later, so the sender stops waiting for it. The copy it holds is not forgotten.
    Held,
    /// The mailbox did not take the entry now; sending it later may succeed. The text says why.
    Later(String),
}

/// What the mailboxes of a lease said about one entry, combined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnOutcome {
    /// Some mailbox holds the entry.
    Taken,
    /// Every mailbox refuses for good.
    Refused(String),
    /// Some mailbox may take it later.
    Later(String),
}

/// Whether an HTTP status is a refusal that sending the same entry again cannot change: a malformed
/// entry (400), an entry too large for the route (413), or a lease whose window has closed (410).
/// Every other status is a wait, including 403 (a key rotation may not be finalized yet), 404 (the
/// mailbox has not seen the lease finalized), 409 (not started, or a sequence the mailbox holds
/// differently), and 429, 503 and 507 (a full or busy store).
pub fn status_is_final(status: u16) -> bool {
    matches!(status, 400 | 410 | 413)
}

/// Reduces what each mailbox answered to one outcome: taken if any mailbox took it, refused only if
/// every mailbox refused, otherwise a wait. No mailbox answering at all is a wait.
pub fn combine(answers: &[PutAnswer]) -> ReturnOutcome {
    if answers.iter().any(|a| matches!(a, PutAnswer::Taken)) {
        return ReturnOutcome::Taken;
    }
    let refused: Vec<u16> = answers
        .iter()
        .filter_map(|a| match a {
            PutAnswer::Refused(status) => Some(*status),
            _ => None,
        })
        .collect();
    if !answers.is_empty() && refused.len() == answers.len() {
        return ReturnOutcome::Refused(format!(
            "every mailbox refused the entry (HTTP {refused:?})"
        ));
    }
    let waits: Vec<String> = answers
        .iter()
        .filter_map(|a| match a {
            PutAnswer::Later(reason) => Some(reason.clone()),
            _ => None,
        })
        .collect();
    let reason = if waits.is_empty() {
        "no mailbox of the lease answered".to_owned()
    } else {
        waits.join("; ")
    };
    ReturnOutcome::Later(reason)
}

/// How long one return PUT may take: a fixed allowance plus time for the entry's bytes at a floor
/// of 16 KiB a second, so a slow uplink still delivers a large entry.
pub fn put_timeout(len: usize) -> std::time::Duration {
    std::time::Duration::from_secs(10) + std::time::Duration::from_millis((len as u64) / 16)
}

/// The entry, judged mailbox by mailbox (see [`ReturnChannel::held`]): `Ok(Some)` only when every
/// mailbox answered with the same bytes; `Ok(None)` when an answering mailbox lacks it or holds other
/// bytes; an error when nothing clearly lacks it and a mailbox did not answer.
pub fn held_combine(
    answers: &[Result<Option<Vec<u8>>, String>],
) -> Result<Option<Vec<u8>>, String> {
    let answered: Vec<&Option<Vec<u8>>> = answers.iter().filter_map(|a| a.as_ref().ok()).collect();
    let failures: Vec<&str> = answers
        .iter()
        .filter_map(|a| a.as_ref().err().map(String::as_str))
        .collect();
    if answered.iter().any(|copy| copy.is_none())
        || answered.windows(2).any(|pair| pair[0] != pair[1])
    {
        return Ok(None);
    }
    if answered.is_empty() {
        return Err("no mailbox answered".to_owned());
    }
    if !failures.is_empty() {
        return Err(failures.join("; "));
    }
    Ok(answered[0].clone())
}

/// The lease's mailboxes, in the order they are tried: its on-chain locators, then the operator's
/// configured mailboxes.
pub struct ReturnChannel {
    channel: Mailboxes,
    candidates: Vec<Candidate>,
}

impl ReturnChannel {
    /// The channel to one lease's mailboxes. An error when no mailbox is named for the lease.
    pub async fn open(
        verifier: Arc<dyn ChainVerifier>,
        operator: &[String],
        options: DeliveryOptions,
        lease_id: u64,
    ) -> Result<Self, String> {
        let channel = Mailboxes::new(verifier, operator, options)?;
        let candidates = channel
            .named_for(lease_id)
            .await
            .map_err(|error| error.to_string())?;
        if candidates.is_empty() {
            return Err("no mailbox is named for the lease".to_owned());
        }
        Ok(Self {
            channel,
            candidates,
        })
    }

    /// Sends one signed return entry to every mailbox of the lease and reduces their answers.
    pub async fn put(&self, lease_id: u64, entry: &[u8]) -> ReturnOutcome {
        let path = format!("/snapshot-returns/{lease_id}");
        let mut answers = Vec::with_capacity(self.candidates.len());
        for candidate in &self.candidates {
            answers.push(self.one(candidate, &path, entry).await);
        }
        combine(&answers)
    }

    /// The entry at `sequence`, judged mailbox by mailbox. Each answering mailbox either holds the
    /// entry or lacks it, and the entry is held (`Some`) only when every mailbox holds the same bytes.
    /// Any answering mailbox that lacks it, or holds other bytes, gives `None`: that mailbox must be
    /// sent the entry again, whatever the silent mailboxes do. A silent mailbox never counts as holding
    /// the entry, nor as lacking it. With no answering mailbox that lacks it, a silent one makes the
    /// answer an error, because it is then unknown whether every mailbox holds it. Each body is
    /// bounded by `limit` while it streams.
    pub async fn held(
        &self,
        lease_id: u64,
        sequence: u64,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let path = format!("/snapshot-returns/{lease_id}/{sequence}");
        let mut answers = Vec::with_capacity(self.candidates.len());
        for candidate in &self.candidates {
            answers.push(self.read(candidate, &path, limit).await);
        }
        held_combine(&answers)
    }

    /// The number of mailboxes of the lease, in the order `put_at` and `held_at` index them.
    pub fn mailbox_count(&self) -> usize {
        self.candidates.len()
    }

    /// The base URL of each mailbox of the lease, in index order.
    pub fn bases(&self) -> Vec<String> {
        self.candidates.iter().map(|c| c.base.clone()).collect()
    }

    /// Whether the base URL is one of the operator's own mailboxes.
    pub fn is_operator(&self, base: &str) -> bool {
        self.channel.operator_bases().iter().any(|own| own == base)
    }

    /// Sends the entry to the mailbox at `index` only. The caller combines the answers of all
    /// mailboxes with [`combine`].
    pub async fn put_at(&self, index: usize, lease_id: u64, entry: &[u8]) -> PutAnswer {
        let path = format!("/snapshot-returns/{lease_id}");
        self.one(&self.candidates[index], &path, entry).await
    }

    /// Reads the entry at `sequence` from the mailbox at `index` only. The caller combines the answers
    /// of all mailboxes with [`held_combine`].
    pub async fn held_at(
        &self,
        index: usize,
        lease_id: u64,
        sequence: u64,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let path = format!("/snapshot-returns/{lease_id}/{sequence}");
        self.read(&self.candidates[index], &path, limit).await
    }

    async fn read(
        &self,
        candidate: &Candidate,
        path: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let request = self
            .channel
            .request(candidate, reqwest::Method::GET, path)
            .await?;
        let mut response = request
            .send()
            .await
            .map_err(|error| format!("mailbox unreachable: {error}"))?;
        match response.status().as_u16() {
            404 => Ok(None),
            200 => {
                let body = bounded_body(&mut response, limit)
                    .await
                    .map_err(|error| format!("body read failed: {error}"))?
                    .ok_or("the held entry is larger than the reader reads")?;
                Ok(Some(body))
            }
            status => Err(format!("mailbox answered HTTP {status}")),
        }
    }

    async fn one(&self, candidate: &Candidate, path: &str, entry: &[u8]) -> PutAnswer {
        let request = match self
            .channel
            .request(candidate, reqwest::Method::PUT, path)
            .await
        {
            Ok(request) => request,
            Err(reason) => return PutAnswer::Later(reason),
        };
        let request = request
            .body(entry.to_vec())
            .timeout(put_timeout(entry.len()));
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => return PutAnswer::Later(format!("mailbox unreachable: {error}")),
        };
        match response.status().as_u16() {
            200 | 204 => PutAnswer::Taken,
            status if status_is_final(status) => PutAnswer::Refused(status),
            409 => PutAnswer::Held,
            status => PutAnswer::Later(format!("mailbox answered HTTP {status}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use crate::testutil::TestChain;

    /// One request as the test server read it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Seen {
        method: String,
        path: String,
        body: Vec<u8>,
    }

    /// Answers each "METHOD path" from a table, with (status, body); a missing key is 404. Reads
    /// the request body by its Content-Length, so a PUT is answered only after its body arrived.
    fn serve(table: BTreeMap<String, (u16, Vec<u8>)>) -> (String, Arc<Mutex<Vec<Seen>>>) {
        let table = Arc::new(Mutex::new(table));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                    if std::io::Read::read(&mut stream, &mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let mut words = text.split_whitespace();
                let method = words.next().unwrap_or("").to_owned();
                let path = words.next().unwrap_or("/").to_owned();
                let length = text
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                let _ = std::io::Read::read_exact(&mut stream, &mut body);
                log.lock().unwrap().push(Seen {
                    method: method.clone(),
                    path: path.clone(),
                    body,
                });
                let (status, reply) = table
                    .lock()
                    .unwrap()
                    .get(&format!("{method} {path}"))
                    .cloned()
                    .unwrap_or((404, Vec::new()));
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = std::io::Write::write_all(&mut stream, head.as_bytes());
                let _ = std::io::Write::write_all(&mut stream, &reply);
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn channel(bases: &[String]) -> ReturnChannel {
        let verifier: Arc<dyn ChainVerifier> = Arc::new(TestChain::new());
        let channel = Mailboxes::new(verifier, bases, DeliveryOptions::default()).unwrap();
        let candidates = bases
            .iter()
            .map(|base| Candidate {
                base: base.clone(),
                onchain: false,
            })
            .collect();
        ReturnChannel {
            channel,
            candidates,
        }
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn only_a_malformed_or_closed_window_answer_is_final() {
        for status in [400, 410, 413] {
            assert!(status_is_final(status), "{status} must be final");
        }
        for status in [403, 404, 409, 429, 500, 503, 507] {
            assert!(!status_is_final(status), "{status} must be a wait");
        }
    }

    #[test]
    fn one_taking_mailbox_is_enough_and_refusals_need_every_mailbox() {
        use PutAnswer::*;
        assert_eq!(combine(&[Refused(400), Taken]), ReturnOutcome::Taken);
        assert_eq!(combine(&[Later("x".into()), Taken]), ReturnOutcome::Taken);
        assert!(matches!(
            combine(&[Refused(400), Refused(410)]),
            ReturnOutcome::Refused(_)
        ));
        // A refusal from one mailbox and a wait from another is a wait: the second may still take it.
        assert!(matches!(
            combine(&[Refused(400), Later("503".into())]),
            ReturnOutcome::Later(_)
        ));
        assert!(matches!(combine(&[]), ReturnOutcome::Later(_)));
    }

    #[test]
    fn a_403_or_404_from_every_mailbox_is_a_wait_not_a_refusal() {
        let (base, _) = serve(BTreeMap::new());
        let channel = channel(std::slice::from_ref(&base));
        // Every path is 404 here: the mailbox has not seen the lease.
        let outcome = rt().block_on(channel.put(7, b"entry"));
        assert!(matches!(outcome, ReturnOutcome::Later(_)), "{outcome:?}");
    }

    #[test]
    fn a_taken_entry_is_sent_once_with_its_bytes() {
        let mut table = BTreeMap::new();
        table.insert("PUT /snapshot-returns/7".to_owned(), (204, Vec::new()));
        let (base, seen) = serve(table);
        let channel = channel(std::slice::from_ref(&base));
        let outcome = rt().block_on(channel.put(7, b"the entry bytes"));
        assert_eq!(outcome, ReturnOutcome::Taken);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "PUT");
        assert_eq!(seen[0].path, "/snapshot-returns/7");
        assert_eq!(seen[0].body, b"the entry bytes");
    }

    #[test]
    fn a_closed_window_from_every_mailbox_is_refused_for_good() {
        let mut table = BTreeMap::new();
        table.insert("PUT /snapshot-returns/7".to_owned(), (410, Vec::new()));
        let (first, _) = serve(table.clone());
        let (second, _) = serve(table);
        let channel = channel(&[first, second]);
        let outcome = rt().block_on(channel.put(7, b"late"));
        assert!(matches!(outcome, ReturnOutcome::Refused(_)), "{outcome:?}");
    }

    #[test]
    fn a_second_mailbox_takes_the_entry_when_the_first_waits() {
        let mut table = BTreeMap::new();
        table.insert("PUT /snapshot-returns/7".to_owned(), (204, Vec::new()));
        let (busy, _) = serve(BTreeMap::from([(
            "PUT /snapshot-returns/7".to_owned(),
            (503, Vec::new()),
        )]));
        let (open, _) = serve(table);
        let channel = channel(&[busy, open]);
        assert_eq!(rt().block_on(channel.put(7, b"e")), ReturnOutcome::Taken);
    }

    #[test]
    fn a_silent_mailbox_is_a_wait() {
        // Nothing listens on this port: the request fails.
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let channel = channel(&[dead]);
        let outcome = rt().block_on(channel.put(7, b"e"));
        assert!(matches!(outcome, ReturnOutcome::Later(_)), "{outcome:?}");
    }

    #[test]
    fn held_reads_the_entry_at_the_sequence_and_is_absent_on_404() {
        let mut table = BTreeMap::new();
        table.insert(
            "GET /snapshot-returns/7/3".to_owned(),
            (200, b"held".to_vec()),
        );
        let (base, _) = serve(table);
        let channel = channel(std::slice::from_ref(&base));
        assert_eq!(
            rt().block_on(channel.held(7, 3, 1024)).unwrap(),
            Some(b"held".to_vec())
        );
        assert_eq!(rt().block_on(channel.held(7, 4, 1024)).unwrap(), None);
    }

    #[test]
    fn a_held_entry_over_the_limit_is_an_error_not_a_match() {
        let mut table = BTreeMap::new();
        table.insert("GET /snapshot-returns/7/3".to_owned(), (200, vec![0u8; 64]));
        let (base, _) = serve(table);
        let channel = channel(std::slice::from_ref(&base));
        assert!(rt().block_on(channel.held(7, 3, 16)).is_err());
    }

    #[test]
    fn held_needs_every_mailbox_to_hold_the_same_entry() {
        let mut both = BTreeMap::new();
        both.insert(
            "GET /snapshot-returns/7/3".to_owned(),
            (200, b"same".to_vec()),
        );
        let (first, _) = serve(both.clone());
        let (second, _) = serve(both);
        let (empty, _) = serve(BTreeMap::new());
        let (other, _) = serve(BTreeMap::from([(
            "GET /snapshot-returns/7/3".to_owned(),
            (200, b"different".to_vec()),
        )]));
        let all = channel(&[first.clone(), second]);
        assert_eq!(
            rt().block_on(all.held(7, 3, 1024)).unwrap(),
            Some(b"same".to_vec())
        );
        // A mailbox without the entry (it restarted) means the entry is not held everywhere.
        let partial = channel(&[first.clone(), empty]);
        assert_eq!(rt().block_on(partial.held(7, 3, 1024)).unwrap(), None);
        let disagree = channel(&[first, other]);
        assert_eq!(rt().block_on(disagree.held(7, 3, 1024)).unwrap(), None);
    }

    #[test]
    fn the_put_timeout_grows_with_the_entry() {
        assert_eq!(put_timeout(0), std::time::Duration::from_secs(10));
        assert!(put_timeout(1 << 20) >= std::time::Duration::from_secs(60));
        assert!(put_timeout(1 << 20) > put_timeout(1 << 10));
    }

    #[test]
    fn held_combine_judges_the_answers_mailbox_by_mailbox() {
        let some = |b: &[u8]| Ok(Some(b.to_vec()));
        let silent = || Err("silent".to_owned());
        assert_eq!(
            held_combine(&[some(b"x"), some(b"x")]),
            Ok(Some(b"x".to_vec()))
        );
        assert_eq!(held_combine(&[some(b"x"), Ok(None)]), Ok(None));
        assert_eq!(held_combine(&[some(b"x"), some(b"y")]), Ok(None));
        assert_eq!(held_combine(&[Ok(None), silent()]), Ok(None));
        assert!(held_combine(&[some(b"x"), silent()]).is_err());
        assert!(held_combine(&[silent()]).is_err());
        assert!(held_combine(&[]).is_err());
    }

    #[test]
    fn a_mailbox_that_lacks_the_entry_gets_it_again_even_with_a_silent_one() {
        let (lacking, _) = serve(BTreeMap::new());
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let channel = channel(&[lacking, dead]);
        assert_eq!(rt().block_on(channel.held(7, 3, 1024)).unwrap(), None);
    }

    #[test]
    fn a_silent_mailbox_beside_one_that_holds_the_entry_is_unknown() {
        let mut table = BTreeMap::new();
        table.insert(
            "GET /snapshot-returns/7/3".to_owned(),
            (200, b"same".to_vec()),
        );
        let (holding, _) = serve(table);
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let channel = channel(&[holding, dead]);
        assert!(rt().block_on(channel.held(7, 3, 1024)).is_err());
    }

    #[test]
    fn a_silent_mailbox_is_not_read_as_holding_no_entry() {
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let (open, _) = serve(BTreeMap::new());
        let channel = channel(&[dead, open]);
        // The answering mailbox lacks the entry, so it is sent again. The silent one is not read
        // as holding it.
        assert_eq!(rt().block_on(channel.held(7, 3, 1024)).unwrap(), None);
    }
}
