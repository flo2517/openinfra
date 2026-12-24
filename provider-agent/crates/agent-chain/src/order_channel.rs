//! The order channel of the snapshot loop (ADR-057 Amendment 4): one lease's sealed orders,
//! read from the lease's mailboxes through the Agent's mailbox channel. The channel is the one
//! place that resolves a locator, checks it against the public-address policy and pins the dial,
//! the same as every other mailbox read.
//!
//! Each reply body is bounded while it streams, so a mailbox cannot make the read hold more than
//! the caller's limit. A mailbox that does not answer is skipped; a 404 from a mailbox is "it
//! holds no order at this sequence". The order's own checks (signature, tenant, lease, expiry)
//! are the caller's: the mailbox is believed about nothing here.

use std::sync::Arc;
use std::time::Instant;

use crate::delivery::{bounded_body, Candidate, DeliveryOptions, Mailboxes};
use crate::verifier::ChainVerifier;

/// Why a read from the lease's mailboxes gave no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderChannelError {
    /// The read did not finish by its deadline.
    DeadlineExceeded,
    /// No mailbox of the lease answered.
    Transport,
}

/// What one mailbox answered for one sequence.
enum Reply {
    Body(Vec<u8>),
    Absent,
}

/// The lease's mailboxes, in the order they are tried: its on-chain locators, then the
/// operator's configured mailboxes.
pub struct OrderChannel {
    channel: Mailboxes,
    candidates: Vec<Candidate>,
}

impl OrderChannel {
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

    /// The bases of the lease's mailboxes, in the order they are tried.
    pub fn bases(&self) -> Vec<String> {
        self.candidates
            .iter()
            .map(|candidate| candidate.base.clone())
            .collect()
    }

    /// The sealed order at `lease_id`/`sequence`, from the first mailbox that holds it. `Ok(None)`
    /// when every mailbox that answered holds none at that sequence. Each reply body is bounded by
    /// `limit` while it streams. The whole read finishes by `deadline`.
    pub async fn fetch(
        &self,
        lease_id: u64,
        sequence: u64,
        limit: usize,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, OrderChannelError> {
        let until = tokio::time::Instant::from_std(deadline);
        let path = format!("/snapshot-orders/{lease_id}/{sequence}");
        let mut answered = false;
        for candidate in &self.candidates {
            match tokio::time::timeout_at(until, self.one(candidate, &path, limit)).await {
                Err(_) => return Err(OrderChannelError::DeadlineExceeded),
                Ok(Err(_)) => continue,
                Ok(Ok(Reply::Body(bytes))) => return Ok(Some(bytes)),
                Ok(Ok(Reply::Absent)) => answered = true,
            }
        }
        if answered {
            Ok(None)
        } else {
            Err(OrderChannelError::Transport)
        }
    }

    async fn one(&self, candidate: &Candidate, path: &str, limit: usize) -> Result<Reply, String> {
        let request = self
            .channel
            .request(candidate, reqwest::Method::GET, path)
            .await?;
        let mut response = request
            .send()
            .await
            .map_err(|error| format!("mailbox unreachable: {error}"))?;
        match response.status().as_u16() {
            404 => Ok(Reply::Absent),
            200 => {
                let body = bounded_body(&mut response, limit)
                    .await
                    .map_err(|error| format!("body read failed: {error}"))?
                    .ok_or("the order is larger than the reader reads")?;
                Ok(Reply::Body(body))
            }
            status => Err(format!("mailbox answered HTTP {status}")),
        }
    }
}

/// The mailboxes a lease's orders are read from, in the order they are tried.
pub async fn lease_mailbox_bases(
    verifier: Arc<dyn ChainVerifier>,
    operator: &[String],
    options: DeliveryOptions,
    lease_id: u64,
) -> Result<Vec<String>, String> {
    Ok(OrderChannel::open(verifier, operator, options, lease_id)
        .await?
        .bases())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use crate::verifier::{ChainError, FinalizedHead, LagStatus, RuntimeVersionInfo};

    /// A chain with no lease locators, so the lease's mailboxes are the operator's.
    struct NoLocators;

    #[async_trait::async_trait]
    impl ChainVerifier for NoLocators {
        fn source_name(&self) -> &'static str {
            "none"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            Ok(FinalizedHead {
                hash: [0u8; 32],
                number: 1,
            })
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            Ok(RuntimeVersionInfo {
                spec_version: 1,
                transaction_version: 1,
            })
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            Ok(LagStatus {
                finalized: FinalizedHead {
                    hash: [0u8; 32],
                    number: 1,
                },
                announced: None,
                finalized_head_stale: None,
            })
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(None)
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            Ok(Vec::new())
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([0u8; 32])
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(0)
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            Ok(())
        }
        fn expected_runtime_version(&self) -> crate::verifier::ExpectedRuntimeVersion {
            crate::verifier::ExpectedRuntimeVersion {
                spec_version: 1,
                transaction_version: 1,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
    }

    /// Answers each path from a table: (status, body). Paths missing from it are 404.
    fn serve(table: BTreeMap<String, (u16, Vec<u8>)>) -> String {
        let table = Arc::new(Mutex::new(table));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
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
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let (status, body) = table
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned()
                    .unwrap_or((404, Vec::new()));
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut stream, reply.as_bytes());
                let _ = std::io::Write::write_all(&mut stream, &body);
            }
        });
        format!("http://{addr}")
    }

    fn channel(bases: &[String]) -> OrderChannel {
        let verifier: Arc<dyn ChainVerifier> = Arc::new(NoLocators);
        let channel = Mailboxes::new(verifier, bases, DeliveryOptions::default()).unwrap();
        let candidates = bases
            .iter()
            .map(|base| Candidate {
                base: base.clone(),
                onchain: false,
            })
            .collect();
        OrderChannel {
            channel,
            candidates,
        }
    }

    fn far_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(10)
    }

    #[tokio::test]
    async fn the_order_comes_from_the_first_mailbox_that_holds_it() {
        let empty = serve(BTreeMap::new());
        let holds = serve(BTreeMap::from([(
            "/snapshot-orders/7/3".to_owned(),
            (200, b"sealed".to_vec()),
        )]));
        let order_channel = channel(&[empty, holds]);
        let got = order_channel.fetch(7, 3, 64, far_deadline()).await.unwrap();
        assert_eq!(got, Some(b"sealed".to_vec()));
    }

    #[tokio::test]
    async fn no_mailbox_holding_the_sequence_is_absent_not_an_error() {
        let order_channel = channel(&[serve(BTreeMap::new())]);
        assert_eq!(
            order_channel.fetch(7, 3, 64, far_deadline()).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_not_read_whole() {
        let big = serve(BTreeMap::from([(
            "/snapshot-orders/7/3".to_owned(),
            (200, vec![b'a'; 65]),
        )]));
        let order_channel = channel(&[big]);
        assert_eq!(
            order_channel.fetch(7, 3, 64, far_deadline()).await,
            Err(OrderChannelError::Transport),
            "the only mailbox's body is over the limit, so nothing answered usefully"
        );
    }
}
