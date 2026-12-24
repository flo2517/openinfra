//! The mailbox transport of peer records (ADR-065 §3), over the same client,
//! on-chain locators and address policy as spec delivery. The HTTP contract is
//! in `protocol/proto/openinfra/mesh/v1/mesh.proto`.

use std::sync::Arc;
use std::time::Duration;

use agent_core::identity::IdentityManager;
use prost::Message;
use tokio::task::JoinSet;
use tracing::debug;

use crate::delivery::{bounded_body, Candidate, DeliveryOptions, Mailboxes};
use crate::mesh_exchange::PeerMailbox;
use crate::peer_record::{self, wire, MAX_RECORD_BYTES};
use crate::verifier::ChainVerifier;

/// The bound on one request to one mailbox, its resolution included. Requests
/// run side by side, so this is also about what a hanging mailbox costs a
/// reconciliation.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// A mailbox holds this many records for a lease at most. A longer list is
/// refused whole, so that one mailbox cannot crowd out what the others hold.
const MAX_LIST_RECORDS: usize = 32;
const MAX_LIST_BYTES: usize = MAX_LIST_RECORDS * (MAX_RECORD_BYTES + 8);

pub const SIGNATURE_HEADER: &str = "X-OpenInfra-Provider-Signature";
pub const BLOCK_HEADER: &str = "X-OpenInfra-Block";

pub struct HttpPeerMailbox {
    channel: Mailboxes,
    identity: Arc<dyn IdentityManager>,
}

impl HttpPeerMailbox {
    /// `operator` are the Agent's configured mailboxes, `options` the address
    /// policy of spec delivery.
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        identity: Arc<dyn IdentityManager>,
        operator: &[String],
        options: DeliveryOptions,
    ) -> Result<Self, String> {
        Ok(Self {
            channel: Mailboxes::new(verifier, operator, options)?,
            identity,
        })
    }

    async fn named_for(&self, lease_id: u64) -> Result<Vec<Candidate>, String> {
        let candidates = self
            .channel
            .named_for(lease_id)
            .await
            .map_err(|error| error.to_string())?;
        if candidates.is_empty() {
            return Err("no mailbox is named for the lease".into());
        }
        Ok(candidates)
    }
}

async fn put_one(
    channel: Mailboxes,
    candidate: Candidate,
    path: String,
    record: Vec<u8>,
) -> Result<(), String> {
    let request = channel
        .request(&candidate, reqwest::Method::PUT, &path)
        .await?;
    let response = request
        .body(record)
        .send()
        .await
        .map_err(|error| format!("mailbox unreachable: {error}"))?;
    match response.status().as_u16() {
        200 => Ok(()),
        status => Err(format!("mailbox answered HTTP {status}")),
    }
}

async fn get_one(
    channel: Mailboxes,
    candidate: Candidate,
    path: String,
    block: u64,
    signature: String,
) -> Result<Vec<Vec<u8>>, String> {
    let request = channel
        .request(&candidate, reqwest::Method::GET, &path)
        .await?;
    let mut response = request
        .header(BLOCK_HEADER, block)
        .header(SIGNATURE_HEADER, signature)
        .send()
        .await
        .map_err(|error| format!("mailbox unreachable: {error}"))?;
    if response.status().as_u16() != 200 {
        return Err(format!("mailbox answered HTTP {}", response.status()));
    }
    let body = bounded_body(&mut response, MAX_LIST_BYTES)
        .await
        .map_err(|error| format!("body read failed: {error}"))?
        .ok_or("the list exceeds its bound")?;
    let list = wire::PeerRecordList::decode(body.as_slice()).map_err(|_| "not a record list")?;
    if list.records.len() > MAX_LIST_RECORDS {
        return Err("the list holds too many records".into());
    }
    Ok(list.records)
}

async fn bounded<T>(
    request: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(REQUEST_TIMEOUT, request)
        .await
        .unwrap_or_else(|_| Err("mailbox timed out".into()))
}

impl PeerMailbox for HttpPeerMailbox {
    /// Sent once a mailbox the recipient reads holds it: one its lease names
    /// on-chain, or, when it names none, one of this Agent's. A copy only in
    /// this Agent's own mailbox may never be read, so it is sent again.
    async fn put_all(&self, records: Vec<(u64, Vec<u8>)>) -> Vec<Result<(), String>> {
        let mut results = Vec::with_capacity(records.len());
        let mut requests = JoinSet::new();
        for (index, (recipient, record)) in records.into_iter().enumerate() {
            results.push(Err(String::new()));
            let Some(sender) = peer_record::claimed_sender(&record) else {
                results[index] = Err("not a peer record".into());
                continue;
            };
            let candidates = match self.named_for(recipient).await {
                Ok(candidates) => candidates,
                Err(error) => {
                    results[index] = Err(error);
                    continue;
                }
            };
            let named: Vec<String> = candidates
                .iter()
                .filter(|c| c.onchain)
                .map(|c| c.base.clone())
                .collect();
            for candidate in candidates {
                let path = format!("/peer-records/{recipient}/{sender}");
                let read = named.is_empty() || named.contains(&candidate.base);
                let request = put_one(self.channel.clone(), candidate, path, record.clone());
                requests.spawn(async move { (index, read, bounded(request).await) });
            }
        }
        while let Some(done) = requests.join_next().await {
            let Ok((index, read, outcome)) = done else {
                continue;
            };
            if results[index].is_err() {
                results[index] = match outcome {
                    Ok(()) if !read => {
                        Err("no mailbox named on-chain for the recipient holds it yet".into())
                    }
                    outcome => outcome,
                };
            }
        }
        results
    }

    async fn get(&self, lease_id: u64) -> Result<Vec<Vec<u8>>, String> {
        let candidates = self.named_for(lease_id).await?;
        let verifier = self.channel.verifier();
        let block = verifier
            .finalized_head()
            .await
            .map_err(|error| error.to_string())?
            .number;
        let genesis = verifier
            .signing_genesis_hash()
            .await
            .map_err(|error| error.to_string())?;
        let signature = self
            .identity
            .sign(&peer_record::fetch_message(&genesis, lease_id, block))
            .await
            .map_err(|error| error.to_string())?;
        let signature = hex::encode(signature);
        let mut requests = JoinSet::new();
        for candidate in candidates {
            let path = format!("/peer-records/{lease_id}");
            let channel = self.channel.clone();
            let request = get_one(channel, candidate, path, block, signature.clone());
            requests.spawn(bounded(request));
        }
        let mut records = Vec::new();
        let mut failure = None;
        let mut answered = false;
        while let Some(done) = requests.join_next().await {
            match done {
                Ok(Ok(held)) => {
                    answered = true;
                    records.extend(held);
                }
                Ok(Err(error)) => {
                    debug!(lease_id, %error, "a mailbox gave no peer records");
                    failure = Some(error);
                }
                Err(_) => {}
            }
        }
        match failure {
            Some(error) if !answered => Err(error),
            _ => Ok(records),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use agent_core::identity::Ed25519IdentityManager;
    use ed25519_dalek::{Signature, VerifyingKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::codec;
    use crate::testutil::TestChain;

    /// A mailbox that keeps what it was sent and serves `held`.
    async fn mailbox(held: Vec<Vec<u8>>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let body = wire::PeerRecordList { records: held }.encode_to_vec();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                // The head, then as much body as it announces.
                loop {
                    let read = stream.read(&mut chunk).await.unwrap_or(0);
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request).to_lowercase();
                    let Some(end) = text.find("\r\n\r\n") else {
                        if read == 0 {
                            break;
                        }
                        continue;
                    };
                    let length = text
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if read == 0 || request.len() >= end + 4 + length {
                        break;
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request).into_owned());
                let answer = if request.starts_with(b"GET") {
                    body.clone()
                } else {
                    Vec::new()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    answer.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&answer).await;
            }
        });
        (base, seen)
    }

    fn record(sender: u64) -> Vec<u8> {
        wire::PeerRecord {
            sender_lease_id: sender,
            ..Default::default()
        }
        .encode_to_vec()
    }

    struct Agent {
        mailbox: HttpPeerMailbox,
        account: [u8; 32],
        _dir: tempfile::TempDir,
    }

    fn agent(chain: Arc<TestChain>, operator: &[String], dev: bool) -> Agent {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(path.clone()).unwrap();
        let seed: [u8; 32] = std::fs::read(path).unwrap().try_into().unwrap();
        let account = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let options = DeliveryOptions {
            allow_non_public_locators_dev: dev,
            ..Default::default()
        };
        let mailbox = HttpPeerMailbox::new(chain, Arc::new(identity), operator, options).unwrap();
        Agent {
            mailbox,
            account,
            _dir: dir,
        }
    }

    /// `pallet-scheduling::DeliveryLocators[lease]` naming one mailbox.
    fn name_on_chain(chain: &TestChain, lease: u64, locator: &str) {
        let mut value = vec![1 << 2];
        let mut fixed = [0u8; 128];
        fixed[..locator.len()].copy_from_slice(locator.as_bytes());
        value.extend_from_slice(&fixed);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(codec::delivery_locators_storage_key(lease), value);
    }

    #[tokio::test]
    async fn records_go_and_come_with_the_providers_signature() {
        let chain = Arc::new(TestChain::new());
        let (base, seen) = mailbox(vec![record(2)]).await;
        let agent = agent(Arc::clone(&chain), &[base], false);

        let sent = agent.mailbox.put_all(vec![(2, record(1))]).await;
        assert_eq!(sent, [Ok(())]);
        assert_eq!(agent.mailbox.get(1).await, Ok(vec![record(2)]));

        let seen = seen.lock().unwrap().clone();
        assert!(seen[0].starts_with("PUT /peer-records/2/1 "), "{}", seen[0]);
        assert!(seen[1].starts_with("GET /peer-records/1 "), "{}", seen[1]);
        let header = |name: &str| {
            seen[1]
                .lines()
                .find_map(|l| {
                    let (key, value) = l.split_once(": ")?;
                    key.eq_ignore_ascii_case(name).then(|| value.to_string())
                })
                .unwrap()
        };
        assert_eq!(header(BLOCK_HEADER), "100");
        let signature = hex::decode(header(SIGNATURE_HEADER)).unwrap();
        let genesis = chain.signing_genesis_hash().await.unwrap();
        VerifyingKey::from_bytes(&agent.account)
            .unwrap()
            .verify_strict(
                &peer_record::fetch_message(&genesis, 1, 100),
                &Signature::from_slice(&signature).unwrap(),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn an_on_chain_locator_is_held_to_the_delivery_policy() {
        let chain = Arc::new(TestChain::new());
        let (base, seen) = mailbox(Vec::new()).await;
        name_on_chain(&chain, 2, &base);

        let strict = agent(Arc::clone(&chain), &[], false);
        let sent = strict.mailbox.put_all(vec![(2, record(1))]).await;
        assert!(sent[0].as_ref().unwrap_err().contains("non-public"));
        assert!(seen.lock().unwrap().is_empty());

        let dev = agent(Arc::clone(&chain), &[], true);
        assert_eq!(dev.mailbox.put_all(vec![(2, record(1))]).await, [Ok(())]);
        // No mailbox named for this one.
        assert!(dev.mailbox.put_all(vec![(3, record(1))]).await[0].is_err());
    }

    /// One mailbox answering junk must not crowd out the others' records.
    #[tokio::test]
    async fn a_list_beyond_the_stores_bound_is_refused_alone() {
        let chain = Arc::new(TestChain::new());
        let (junk, _) = mailbox(vec![Vec::new(); 256]).await;
        let (good, _) = mailbox(vec![record(2)]).await;
        let agent = agent(chain, &[junk.clone(), good], false);
        assert_eq!(agent.mailbox.get(1).await, Ok(vec![record(2)]));

        let alone = self::agent(Arc::new(TestChain::new()), &[junk], false);
        assert!(alone.mailbox.get(1).await.is_err());
    }

    /// The recipient reads what its lease names, not this Agent's mailboxes.
    #[tokio::test]
    async fn a_copy_only_in_this_agents_mailbox_is_not_sent() {
        let chain = Arc::new(TestChain::new());
        let (own, seen) = mailbox(Vec::new()).await;
        let gone = {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://127.0.0.1:{}", port.local_addr().unwrap().port())
        };
        name_on_chain(&chain, 2, &gone);
        name_on_chain(&chain, 3, &own);
        let agent = agent(chain, &[own], true);

        let sent = agent
            .mailbox
            .put_all(vec![(2, record(1)), (3, record(1)), (4, record(1))])
            .await;
        assert!(sent[0].is_err(), "{:?}", sent[0]);
        // Named by the recipient, and named by nobody.
        assert_eq!(sent[1..], [Ok(()), Ok(())]);
        assert!(seen
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("PUT /peer-records/2/1 ")));
    }

    #[tokio::test]
    async fn a_hanging_mailbox_does_not_hold_back_the_others() {
        let chain = Arc::new(TestChain::new());
        // Accepted by the OS backlog, never answered.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hanging = format!("http://127.0.0.1:{}", silent.local_addr().unwrap().port());
        let (base, _) = mailbox(vec![record(2)]).await;
        let agent = agent(chain, &[hanging, base], false);

        let started = std::time::Instant::now();
        let records = vec![(2, record(1)), (3, record(1)), (4, record(1))];
        assert_eq!(
            agent.mailbox.put_all(records).await,
            [Ok(()), Ok(()), Ok(())]
        );
        assert_eq!(agent.mailbox.get(1).await, Ok(vec![record(2)]));
        // Side by side: one bound for the puts and one for the fetch.
        assert!(started.elapsed() < REQUEST_TIMEOUT * 3);
    }
}
