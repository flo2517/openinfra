//! The HTTP side of the storage node list (ADR-068 Amendment 3): the storage mailboxes this
//! Agent is configured with, read over the same client, address policy and time bound as the
//! other mailbox reads.
//!
//! v1 has no on-chain storage locators: the storage directory reads the operator-configured
//! mailboxes, as the Control Plane's directory does. A mailbox answers `GET /storage-records`
//! with a page of at most `PAGE_SIZE` records, from the cursor `after` on, and the page is
//! bounded in bytes while it streams. Every record is checked by `storage_directory::list`, so
//! the mailbox is believed about nothing here.

use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;

use crate::delivery::{bounded_body, Candidate, DeliveryOptions, Mailboxes};
use crate::storage_directory::{list, Listing, Page, PageSource, MAX_PAGE_BYTES, PAGE_SIZE};
use crate::verifier::ChainVerifier;

/// One page as the mailbox sends it.
#[derive(Deserialize)]
struct WirePage {
    records: Vec<String>,
    next: String,
    complete: bool,
}

/// The configured storage mailboxes, read through one channel.
pub struct StorageMailboxes {
    channel: Mailboxes,
}

impl StorageMailboxes {
    /// `operator` are the configured storage mailboxes; an empty list is an error, since the
    /// listing would have nothing to read.
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        operator: &[String],
        options: DeliveryOptions,
    ) -> Result<Self, String> {
        if operator.is_empty() {
            return Err("no storage mailbox is configured".to_owned());
        }
        Ok(Self {
            channel: Mailboxes::new(verifier, operator, options)?,
        })
    }

    /// One page source per configured mailbox, named by its validated base.
    pub fn pages(&self) -> Vec<(String, MailboxPages<'_>)> {
        self.channel
            .operator_bases()
            .iter()
            .map(|base| {
                (
                    base.clone(),
                    MailboxPages {
                        channel: &self.channel,
                        candidate: Candidate {
                            base: base.clone(),
                            onchain: false,
                        },
                    },
                )
            })
            .collect()
    }
}

/// The pages of one storage mailbox.
pub struct MailboxPages<'a> {
    channel: &'a Mailboxes,
    candidate: Candidate,
}

#[async_trait]
impl PageSource for MailboxPages<'_> {
    async fn page(&self, after: Option<&str>) -> Result<Page, String> {
        let mut path = format!("/storage-records?limit={PAGE_SIZE}");
        if let Some(cursor) = after {
            path.push_str("&after=");
            path.push_str(&encode_cursor(cursor));
        }
        let request = self
            .channel
            .request(&self.candidate, reqwest::Method::GET, &path)
            .await?;
        let mut response = request
            .send()
            .await
            .map_err(|error| format!("mailbox unreachable: {error}"))?;
        if response.status().as_u16() != 200 {
            return Err(format!("mailbox answered HTTP {}", response.status()));
        }
        let body = bounded_body(&mut response, MAX_PAGE_BYTES)
            .await
            .map_err(|error| format!("body read failed: {error}"))?
            .ok_or("the page is larger than the directory reads")?;
        let wire: WirePage = serde_json::from_slice(&body)
            .map_err(|_| "the page is not a record list".to_owned())?;
        Ok(Page {
            records: wire.records,
            next: wire.next,
            complete: wire.complete,
        })
    }
}

/// The cursor with every byte outside the unreserved set percent-encoded.
fn encode_cursor(cursor: &str) -> String {
    cursor
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// The storage node list from the configured mailboxes: the live nodes at the finalized head,
/// and each mailbox's records checked under the node's current key. See `storage_directory`.
pub async fn list_storage_nodes(
    verifier: Arc<dyn ChainVerifier>,
    operator: &[String],
    options: DeliveryOptions,
    chain_genesis: [u8; 32],
    now: u64,
) -> Result<Listing, String> {
    let mailboxes = StorageMailboxes::new(verifier.clone(), operator, options)?;
    let pages = mailboxes.pages();
    let named: Vec<(String, &dyn PageSource)> = pages
        .iter()
        .map(|(name, source)| (name.clone(), source as &dyn PageSource))
        .collect();
    list(verifier.as_ref(), &named, chain_genesis, now).await
}

#[cfg(test)]
pub(crate) mod test_server {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// How a test mailbox answers: (status, body) for the request path, query included.
    pub(crate) type Responder = Arc<dyn Fn(&str) -> (u16, Vec<u8>) + Send + Sync>;

    /// Answers each request with `respond(path)`. Returns the mailbox's base URL on 127.0.0.1.
    pub(crate) async fn serve(respond: Responder) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let respond = respond.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read_exact(&mut byte).await.is_err() || head.len() > 8192 {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let (status, body) = respond(&path);
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_keeps_the_unreserved_bytes_and_encodes_the_rest() {
        assert_eq!(encode_cursor("a-b_c.d~9"), "a-b_c.d~9");
        assert_eq!(encode_cursor("a b/c+"), "a%20b%2Fc%2B");
    }

    #[test]
    fn an_empty_operator_list_is_an_error() {
        let chain: Arc<dyn ChainVerifier> = Arc::new(NoChain);
        assert!(StorageMailboxes::new(chain, &[], DeliveryOptions::default()).is_err());
    }

    struct NoChain;

    #[async_trait]
    impl ChainVerifier for NoChain {
        fn source_name(&self) -> &'static str {
            "none"
        }
        async fn finalized_head(
            &self,
        ) -> Result<crate::verifier::FinalizedHead, crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        async fn runtime_version(
            &self,
        ) -> Result<crate::verifier::RuntimeVersionInfo, crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        async fn lag_status(
            &self,
        ) -> Result<crate::verifier::LagStatus, crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        async fn read_storage_finalized(
            &self,
            _key: &[u8],
        ) -> Result<Option<Vec<u8>>, crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        async fn account_nonce(
            &self,
            _account: &[u8; 32],
        ) -> Result<u64, crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        async fn submit_extrinsic(
            &self,
            _extrinsic: &[u8],
        ) -> Result<(), crate::verifier::ChainError> {
            unreachable!("no read is made in this test")
        }
        fn expected_runtime_version(&self) -> crate::verifier::ExpectedRuntimeVersion {
            unreachable!("no read is made in this test")
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
    }
}
