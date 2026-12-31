//! ADR-044 §1 source 2: the operator's own full node. The operator trusts
//! its own node -- "this adds no third party" -- which is only true while the
//! endpoint really is the operator's: this module fences the endpoint to
//! loopback addresses or a local socket at config load (design §6: "a remote
//! endpoint is refused at config load, never at runtime"). No configuration
//! path points the Agent at a Control-Plane- or Portal-run RPC endpoint.
//!
//! Trust caveat, stated without whitewashing (design §2.1b): this source
//! trusts the node's word about what is finalized -- there is no GRANDPA
//! verification here. It is the ADR-permitted secondary, never the default;
//! the embedded light client ([`crate::source_light`]) is the source that
//! satisfies issue #228's first acceptance criterion.
//!
//! Transport: JSON-RPC over HTTP/1.1 (hand-rolled on tokio -- the Go bridge's
//! `RPCClient` is the shape, design §2.1b) or over a local Unix socket;
//! `https://` additionally gets ADR-048 §2's explicit rustls configuration
//! (never library defaults). `ws://`/`wss://` are refused in this slice --
//! the node's HTTP RPC surface covers the fenced configuration; a WebSocket
//! transport adds nothing for loopback and lands only if a real need appears.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_core::ChainSettings;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use crate::verifier::{
    ChainError, ChainVerifier, ExpectedRuntimeVersion, FinalityTracker, FinalizedHead, LagStatus,
    RuntimeVersionInfo, EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION,
};

/// Per-RPC bound (design §3.4: expiry is a refusal, never a hang).
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// The operator node endpoint after fencing: exactly one of a loopback TCP
/// address (plaintext `http://` or ADR-048 §2 TLS `https://`) or a local
/// Unix socket path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorEndpoint {
    /// `http://<loopback>:<port>` -- plaintext is acceptable here because the
    /// connection never leaves the machine (loopback-fenced by construction).
    Http(SocketAddr),
    /// `https://<loopback>:<port>` -- TLS with the shared
    /// [`agent_tls::openinfra_crypto_provider`] (ADR-048 §2).
    Https(SocketAddr),
    /// `unix://<path>` -- a local socket (ADR-044 §1's "or a local socket").
    Unix(PathBuf),
}

/// ADR-044 §1 source 2's fencing, enforced at config load (design §6): the
/// endpoint must be loopback or a local socket. Everything else -- remote
/// hosts, hostnames (including `localhost`: a name can resolve anywhere via
/// /etc/hosts or DNS, so only literal loopback addresses are accepted),
/// `ws://`/`wss://` (not implemented in this slice) -- is refused with the
/// reason, never dialled.
///
/// `https://` additionally requires `operator_node_tls_ca_path` to name a
/// readable PEM root bundle: without roots there is no verification, and an
/// unverified TLS connection to a node whose identity is not pinned would be
/// a silent downgrade (fail-closed: refused).
pub fn fence_operator_endpoint(
    endpoint: &str,
    tls_ca_path: &Path,
) -> Result<OperatorEndpoint, ChainError> {
    let (scheme, rest) = endpoint
        .split_once("://")
        .ok_or_else(|| endpoint_refused(endpoint, "missing scheme (http/https/unix)"))?;
    match scheme {
        "http" | "https" => {
            // Split host/port, handling bracketed IPv6 literals ("[::1]:9944")
            // before the plain "host:port" case -- a bare split_once(':')
            // would split inside the brackets.
            let (host, port): (String, &str) =
                if let Some(rest_after_bracket) = rest.strip_prefix('[') {
                    let (inner, remainder) = rest_after_bracket
                        .split_once(']')
                        .ok_or_else(|| endpoint_refused(endpoint, "unterminated IPv6 literal"))?;
                    let remainder = remainder
                        .strip_prefix(':')
                        .ok_or_else(|| endpoint_refused(endpoint, "missing port"))?;
                    (inner.to_string(), remainder)
                } else {
                    let (host, port) = rest
                        .split_once(':')
                        .ok_or_else(|| endpoint_refused(endpoint, "missing port"))?;
                    (host.to_string(), port)
                };
            let port: u16 = port
                .parse()
                .map_err(|_| endpoint_refused(endpoint, "port is not a number"))?;
            // Literal loopback addresses only -- see the function doc for why
            // hostnames (even "localhost") are refused.
            let ip: IpAddr = host.parse().map_err(|_| {
                endpoint_refused(
                    endpoint,
                    "host is not a literal loopback address (127.0.0.0/8 or ::1); \
                         hostnames are refused even when they resolve to loopback",
                )
            })?;
            if !ip.is_loopback() {
                return Err(endpoint_refused(
                    endpoint,
                    "host is not loopback: ADR-044 §1 source 2 permits the operator's own \
                     node over loopback or a local socket only -- a remote endpoint is a \
                     third party's RPC, which ADR-044 §1 prohibits for every source",
                ));
            }
            let socket = SocketAddr::new(ip, port);
            if scheme == "https" {
                if tls_ca_path.as_os_str().is_empty() {
                    return Err(endpoint_refused(
                        endpoint,
                        "https:// requires operator_node_tls_ca_path (a PEM root bundle to \
                         verify the node's certificate under ADR-048 §2); no insecure \
                         fallback exists",
                    ));
                }
                if !tls_ca_path.is_file() {
                    return Err(endpoint_refused(
                        endpoint,
                        &format!(
                            "operator_node_tls_ca_path {} is not a readable file",
                            tls_ca_path.display()
                        ),
                    ));
                }
                Ok(OperatorEndpoint::Https(socket))
            } else {
                Ok(OperatorEndpoint::Http(socket))
            }
        }
        "unix" => {
            // unix:///path (three slashes: empty host, absolute path).
            if !rest.starts_with('/') {
                return Err(endpoint_refused(
                    endpoint,
                    "unix:// requires an absolute path",
                ));
            }
            Ok(OperatorEndpoint::Unix(PathBuf::from(rest)))
        }
        "ws" | "wss" => Err(endpoint_refused(
            endpoint,
            "WebSocket JSON-RPC is not implemented in this slice; the node's HTTP RPC \
             surface covers the loopback/local-socket configuration (ADR-044 §1 source 2)",
        )),
        other => Err(endpoint_refused(
            endpoint,
            &format!("unsupported scheme {other:?} (http/https/unix only)"),
        )),
    }
}

fn endpoint_refused(endpoint: &str, reason: &str) -> ChainError {
    ChainError::EndpointRefused(format!(
        "operator node endpoint {endpoint:?} refused: {reason}"
    ))
}

/// ADR-048 §2 (docs/adr/048-no-nist-p256.md): the Agent's operator-node TLS
/// uses the SHARED explicit rustls `CryptoProvider` -- `agent_tls::
/// openinfra_crypto_provider()`, the Agent's single source of truth for its
/// TLS crypto policy (PR #273 review N2 convergence: this crate's former
/// local copy and #258's agent-cli one are now that one helper, carrying the
/// strictest of the two profiles -- X25519MLKEM768/X25519 key exchange,
/// ED25519-only signature verification, TLS 1.3 AEAD cipher suites, and the
/// client config below offers TLS 1.3 only). "CA required" is this call
/// site's contract: an `https://` endpoint without a configured root bundle
/// is refused by the fencing above -- no insecure fallback exists.
///
/// The rustls [`rustls::ClientConfig`] for `https://` operator endpoints:
/// [`agent_tls::openinfra_crypto_provider`]'s explicit provider, TLS 1.3
/// only, and the operator-configured PEM roots.
fn operator_tls_config(ca_path: &Path) -> Result<rustls::ClientConfig, ChainError> {
    let ca_pem = std::fs::read(ca_path).map_err(|error| {
        ChainError::EndpointRefused(format!("read operator_node_tls_ca_path: {error}"))
    })?;
    tls13_config(&ca_pem)
        .map_err(|error| ChainError::EndpointRefused(format!("operator_node_tls_ca_path: {error}")))
}

/// The Agent's TLS client policy (ADR-048 §2) with `ca_pem` as the only
/// authorities.
pub(crate) fn tls13_config(ca_pem: &[u8]) -> Result<rustls::ClientConfig, String> {
    let provider = agent_tls::openinfra_crypto_provider();
    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut &ca_pem[..]) {
        let cert = cert.map_err(|error| format!("parse PEM: {error}"))?;
        root_store
            .add(cert)
            .map_err(|error| format!("add TLS root: {error}"))?;
    }
    if root_store.is_empty() {
        return Err("no PEM certificate".to_owned());
    }
    Ok(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| format!("TLS 1.3 provider/config mismatch: {error}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    )
}

/// The operator-node chain source.
pub struct OperatorNodeSource {
    endpoint: OperatorEndpoint,
    tls_ca_path: PathBuf,
    genesis_hash: [u8; 32],
    expected: ExpectedRuntimeVersion,
    max_finality_lag: u64,
    max_finality_stale: Duration,
    next_id: AtomicU64,
    /// D1 (PR #273 review): the wall-clock half of ADR-044 §5's gate on this
    /// source too -- design §4.3 describes the operator source measuring
    /// "finalized-head age vs chain_getHeader height + wall-clock bound".
    /// Without it, a frozen node (best == finalized, both old) passes a
    /// block-count-only gate and slice 2 would act on a stale view.
    tracker: Arc<Mutex<FinalityTracker>>,
    /// The Agent's provider-signed submissions through this source (see
    /// [`crate::submit::SubmitLedger`]).
    submit_ledger: crate::submit::SubmitLedger,
}

impl OperatorNodeSource {
    /// Fences the configured endpoint (refusing anything that is not the
    /// operator's own loopback/local-socket node) and binds the genesis hash
    /// by reading block 0 from the node -- the same domain-binding value the
    /// chain spec carries for the light-client source (ADR-044 §7; design
    /// §2.1 "chain spec management"). Fails closed: an unreachable node or
    /// an unreadable block 0 is a construction error, never a zero hash.
    pub async fn connect(settings: &ChainSettings) -> Result<Self, ChainError> {
        let endpoint = fence_operator_endpoint(
            &settings.operator_node_endpoint,
            &settings.operator_node_tls_ca_path,
        )?;
        let source = Self {
            endpoint: endpoint.clone(),
            tls_ca_path: settings.operator_node_tls_ca_path.clone(),
            genesis_hash: [0u8; 32], // replaced below; never used in this state
            // The expected versions are build constants (issue #276 item
            // 1), never config: the fixed layouts/call encodings behind them
            // are part of this build's contract. The lag bounds below stay
            // configurable (operation bounds).
            expected: ExpectedRuntimeVersion {
                spec_version: EXPECTED_SPEC_VERSION,
                transaction_version: EXPECTED_TRANSACTION_VERSION,
            },
            max_finality_lag: settings.max_finality_lag,
            max_finality_stale: Duration::from_secs(settings.max_finality_stale_secs),
            next_id: AtomicU64::new(1),
            tracker: Arc::new(Mutex::new(FinalityTracker::new())),
            submit_ledger: crate::submit::SubmitLedger::default(),
        };
        let genesis_hash = source.read_genesis_hash().await?;
        Ok(Self {
            genesis_hash,
            ..source
        })
    }

    async fn read_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
        let genesis = self
            .rpc("chain_getBlockHash", serde_json::json!([0]))
            .await?;
        let genesis_hex = genesis.as_str().ok_or_else(|| {
            ChainError::MalformedResponse("chain_getBlockHash(0): expected a hex string".into())
        })?;
        parse_hash32(genesis_hex)
    }

    /// One JSON-RPC call over the fenced transport.
    async fn rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ChainError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&request).map_err(|error| {
            ChainError::MalformedResponse(format!("serialize request: {error}"))
        })?;
        let response_text = tokio::time::timeout(RPC_TIMEOUT, self.send_http(&body))
            .await
            .map_err(|_elapsed| ChainError::Timeout)??;
        let value: serde_json::Value = serde_json::from_str(&response_text).map_err(|error| {
            ChainError::MalformedResponse(format!("{method}: non-JSON response: {error}"))
        })?;
        if let Some(error) = value.get("error") {
            return Err(ChainError::Rpc(format!("{method}: {error}")));
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| ChainError::MalformedResponse(format!("{method}: no result field")))
    }

    /// The hand-rolled HTTP/1.1 JSON-RPC exchange (Connection: close per
    /// call -- the Agent's reads are low-rate and sequential; no pooling in
    /// this slice). TLS only for [`OperatorEndpoint::Https`], with the
    /// ADR-048 §2 provider.
    async fn send_http(&self, body: &[u8]) -> Result<String, ChainError> {
        let host_header = match &self.endpoint {
            OperatorEndpoint::Http(addr) => addr.to_string(),
            OperatorEndpoint::Https(addr) => addr.to_string(),
            OperatorEndpoint::Unix(_) => "localhost".to_string(),
        };
        let mut request = format!(
            "POST / HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);

        let mut stream = match &self.endpoint {
            OperatorEndpoint::Http(addr) => HttpStream::Tcp(
                TcpStream::connect(addr)
                    .await
                    .map_err(|error| ChainError::Rpc(format!("connect {}: {error}", addr)))?,
            ),
            OperatorEndpoint::Https(addr) => {
                let tls = operator_tls_config(&self.tls_ca_path)?;
                let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls));
                // Owned String -> owned ServerName (the borrow checker
                // requires the name to outlive the connect call).
                let host = addr.ip().to_string();
                let server_name =
                    rustls::pki_types::ServerName::try_from(host).map_err(|error| {
                        ChainError::EndpointRefused(format!("TLS server name for {addr}: {error}"))
                    })?;
                let tcp = TcpStream::connect(addr)
                    .await
                    .map_err(|error| ChainError::Rpc(format!("connect {addr}: {error}")))?;
                let tls_stream = connector.connect(server_name, tcp).await.map_err(|error| {
                    ChainError::Rpc(format!("TLS handshake with {addr}: {error}"))
                })?;
                HttpStream::Tls(Box::new(tls_stream))
            }
            OperatorEndpoint::Unix(path) => {
                HttpStream::Unix(UnixStream::connect(path).await.map_err(|error| {
                    ChainError::Rpc(format!("connect {}: {error}", path.display()))
                })?)
            }
        };

        stream
            .write_all(&request)
            .await
            .map_err(|error| ChainError::Rpc(format!("write JSON-RPC request: {error}")))?;
        stream.flush().await.ok();

        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .map_err(|error| ChainError::Rpc(format!("read JSON-RPC response: {error}")))?;
        parse_http_body(&response)
    }

    /// The finalized head, observed and (for the staleness bound) timed by
    /// the caller-side tracker below.
    async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
        let hash = self
            .rpc("chain_getFinalizedHead", serde_json::json!([]))
            .await?;
        // A null result means the node itself reports no finalized head: an
        // explicit NotSynced refusal, never a hang.
        if hash.is_null() {
            return Err(ChainError::NotSynced(
                "the operator node reports no finalized head".into(),
            ));
        }
        let hash_hex = hash.as_str().ok_or_else(|| {
            ChainError::MalformedResponse("chain_getFinalizedHead: expected a hex string".into())
        })?;
        if hash_hex == "0x" || hash_hex.is_empty() {
            return Err(ChainError::NotSynced(
                "the operator node reports no finalized head".into(),
            ));
        }
        let hash = parse_hash32(hash_hex)?;
        let header = self
            .rpc(
                "chain_getHeader",
                serde_json::json!([format!("0x{}", hex::encode(hash))]),
            )
            .await?;
        let number = parse_block_number(header.get("number").ok_or_else(|| {
            ChainError::MalformedResponse("chain_getHeader: no number field".into())
        })?)?;
        Ok(FinalizedHead { hash, number })
    }
}

enum HttpStream {
    Tcp(TcpStream),
    // Boxed: tokio-rustls's TlsStream is ~1.1 KiB (its own buffers), and
    // clippy::large_enum_variant is right -- the TLS variant is rare and the
    // indirection costs one pointer on the hot (plaintext) paths.
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Unix(UnixStream),
}

impl HttpStream {
    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.write_all(buf).await,
            Self::Tls(stream) => stream.write_all(buf).await,
            Self::Unix(stream) => stream.write_all(buf).await,
        }
    }
    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush().await,
            Self::Tls(stream) => stream.flush().await,
            Self::Unix(stream) => stream.flush().await,
        }
    }
    async fn read_to_end(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read_to_end(buf).await,
            Self::Tls(stream) => stream.read_to_end(buf).await,
            Self::Unix(stream) => stream.read_to_end(buf).await,
        }
    }
}

/// Splits an HTTP/1.1 response into its body and validates the status line.
/// Refuses non-2xx statuses and chunked/gzip encodings this hand-rolled
/// client does not decode (a JSON-RPC node answering a simple POST with
/// `Content-Length` is the contract; anything else surfaces as an error
/// rather than a mis-parse).
fn parse_http_body(response: &[u8]) -> Result<String, ChainError> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| {
            ChainError::MalformedResponse("HTTP response has no header terminator".into())
        })?;
    let (head, body) = response.split_at(split);
    let head_text = String::from_utf8_lossy(head);
    let mut lines = head_text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| ChainError::MalformedResponse("empty HTTP status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            ChainError::MalformedResponse(format!("malformed status line {status_line:?}"))
        })?;
    if !(200..300).contains(&status) {
        return Err(ChainError::Rpc(format!(
            "operator node returned HTTP {status}"
        )));
    }
    let headers_lower = head_text.to_ascii_lowercase();
    if headers_lower.contains("transfer-encoding: chunked") {
        return Err(ChainError::MalformedResponse(
            "chunked transfer-encoding is not decoded by this client".into(),
        ));
    }
    if headers_lower.contains("content-encoding:") {
        return Err(ChainError::MalformedResponse(
            "content-encoding is not decoded by this client".into(),
        ));
    }
    String::from_utf8(body[4..].to_vec()).map_err(|error| {
        ChainError::MalformedResponse(format!("response body is not UTF-8: {error}"))
    })
}

fn parse_hash32(hex_value: &str) -> Result<[u8; 32], ChainError> {
    let trimmed = hex_value.strip_prefix("0x").unwrap_or(hex_value);
    let bytes = hex::decode(trimmed)
        .map_err(|error| ChainError::MalformedResponse(format!("hash is not hex: {error}")))?;
    bytes.as_slice().try_into().map_err(|_| {
        ChainError::MalformedResponse(format!("hash is {} bytes, expected 32", bytes.len()))
    })
}

fn parse_block_number(value: &serde_json::Value) -> Result<u64, ChainError> {
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| ChainError::MalformedResponse("block number out of u64 range".into())),
        serde_json::Value::String(text) => {
            let trimmed = text.strip_prefix("0x").unwrap_or(text);
            u64::from_str_radix(trimmed, 16).map_err(|error| {
                ChainError::MalformedResponse(format!("block number {text:?}: {error}"))
            })
        }
        other => Err(ChainError::MalformedResponse(format!(
            "block number: unexpected JSON shape {other}"
        ))),
    }
}

/// Parses a `system_accountNextIndex` result: a JSON number or a hex
/// quantity string (the two shapes Substrate-family nodes answer across
/// versions). Refuses anything else -- a nonce is never guessed.
fn parse_account_index(value: &serde_json::Value) -> Result<u64, ChainError> {
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| ChainError::MalformedResponse("account nonce out of u64 range".into())),
        serde_json::Value::String(text) => {
            let trimmed = text.strip_prefix("0x").unwrap_or(text);
            u64::from_str_radix(trimmed, 16).map_err(|error| {
                ChainError::MalformedResponse(format!("account nonce {text:?}: {error}"))
            })
        }
        other => Err(ChainError::MalformedResponse(format!(
            "account nonce: unexpected JSON shape {other}"
        ))),
    }
}

#[async_trait::async_trait]
impl ChainVerifier for OperatorNodeSource {
    fn source_name(&self) -> &'static str {
        "operator_node"
    }

    fn submit_ledger(&self) -> Option<&crate::submit::SubmitLedger> {
        Some(&self.submit_ledger)
    }

    async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
        self.finalized_head().await
    }

    async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
        let value = self
            .rpc("state_getRuntimeVersion", serde_json::json!([]))
            .await?;
        let spec = value
            .get("specVersion")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| ChainError::MalformedResponse("no specVersion".into()))?;
        let tx = value
            .get("transactionVersion")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| ChainError::MalformedResponse("no transactionVersion".into()))?;
        Ok(RuntimeVersionInfo {
            spec_version: u32::try_from(spec)
                .map_err(|_| ChainError::MalformedResponse("specVersion out of u32".into()))?,
            transaction_version: u32::try_from(tx).map_err(|_| {
                ChainError::MalformedResponse("transactionVersion out of u32".into())
            })?,
        })
    }

    async fn lag_status(&self) -> Result<LagStatus, ChainError> {
        // Design §4.3 concept 1, operator-node form: the finalized head's age
        // vs the node's own best-block height. The node's `chain_getHeader`
        // height is the announcement; the wall-clock half is this source's
        // own finality tracker (D1, PR #273 review): how long the finalized
        // head has not advanced as observed through this source's reads. A
        // frozen node (best == finalized, both old) is caught by the
        // staleness bound even though its block-count lag stays 0.
        let finalized = self.finalized_head().await?;
        {
            let mut tracker = self
                .tracker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracker.observe(finalized.number, Instant::now());
        }
        let best = self
            .rpc("chain_getHeader", serde_json::json!([]))
            .await
            .ok()
            .and_then(|header| {
                header
                    .get("number")
                    .and_then(|number| parse_block_number(number).ok())
            });
        let announced = best.map(|number| FinalizedHead {
            hash: [0u8; 32], // the announcement is used for its height only
            number,
        });
        let staleness = self
            .tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .staleness(Instant::now());
        Ok(LagStatus {
            finalized,
            announced,
            finalized_head_stale: staleness,
        })
    }

    async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
        let head = self.finalized_head().await?;
        let value = self
            .rpc(
                "state_getStorage",
                serde_json::json!([
                    format!("0x{}", hex::encode(key)),
                    format!("0x{}", hex::encode(head.hash))
                ]),
            )
            .await?;
        match value {
            serde_json::Value::Null => Ok(None),
            serde_json::Value::String(hex_value) => {
                let trimmed = hex_value.strip_prefix("0x").unwrap_or(&hex_value);
                let bytes = hex::decode(trimmed).map_err(|error| {
                    ChainError::MalformedResponse(format!("state_getStorage: {error}"))
                })?;
                Ok(Some(bytes))
            }
            other => Err(ChainError::MalformedResponse(format!(
                "state_getStorage: unexpected response shape {other}"
            ))),
        }
    }

    async fn read_storage_many_finalized(
        &self,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<Vec<u8>>>, ChainError> {
        let head = self.finalized_head().await?;
        let value = self
            .rpc(
                "state_queryStorageAt",
                crate::verifier::query_storage_params(keys, &head),
            )
            .await?;
        crate::verifier::parse_query_storage_response(keys, &head, &value)
    }

    async fn read_storage_keys_paged(
        &self,
        prefix: &[u8],
        count: u32,
        start_key: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, ChainError> {
        // Finalized-only, like every read here (ADR-044 §2): the node's own
        // finalized head is the block argument. The operator's node is a full
        // Substrate node, so state_getKeysPaged is the standard method
        // (prefix, count, startKey, blockHash) -- the same shape smoldot
        // answers (source_light.rs's implementation).
        let head = self.finalized_head().await?;
        let value = self
            .rpc(
                "state_getKeysPaged",
                serde_json::json!([
                    format!("0x{}", hex::encode(prefix)),
                    count,
                    start_key.map(|key| format!("0x{}", hex::encode(key))),
                    format!("0x{}", hex::encode(head.hash))
                ]),
            )
            .await?;
        crate::verifier::parse_keys_response("state_getKeysPaged", &value)
    }

    async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
        // Bound at construction from the node's own chain_getBlockHash(0)
        // (fail-closed): always available here (design §4.2).
        Ok(self.genesis_hash)
    }

    async fn current_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
        self.read_genesis_hash().await
    }

    async fn account_nonce(&self, account: &[u8; 32]) -> Result<u64, ChainError> {
        // SS58, not hex: this node's `system_accountNextIndex` rejects the
        // raw `0x`-hex public key ("Base 58 requirement is violated" --
        // #305's live run) exactly like smoldot's light-client surface does
        // (its AccountId deserializer runs ss58::decode -- no hex
        // fallback). See the ss58 module's doc.
        let value = self
            .rpc(
                "system_accountNextIndex",
                serde_json::json!([crate::ss58::ss58_address(account)]),
            )
            .await?;
        parse_account_index(&value)
    }

    async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError> {
        // ADR-044 §1 source 2: JSON-RPC author_submitExtrinsic to the
        // operator's OWN node (the fenced loopback/local-socket endpoint --
        // design §4.2: the node only relays; the extrinsic is signed by the
        // provider key). The JSON-RPC reply is an acceptance acknowledgement,
        // never the evidence: the submitter verifies the effect by re-reading
        // finalized state through this source (design §4.4).
        let value = self
            .rpc(
                "author_submitExtrinsic",
                serde_json::json!([format!("0x{}", hex::encode(extrinsic))]),
            )
            .await?;
        if value.is_null() {
            return Err(ChainError::MalformedResponse(
                "author_submitExtrinsic: null result".into(),
            ));
        }
        Ok(())
    }

    fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
        self.expected
    }

    fn max_finality_lag(&self) -> u64 {
        self.max_finality_lag
    }

    fn max_finality_stale(&self) -> Duration {
        self.max_finality_stale
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- endpoint fencing (ADR-044 §1 source 2; design §6) -----------------

    #[test]
    fn loopback_http_endpoints_are_accepted() {
        let endpoint =
            fence_operator_endpoint("http://127.0.0.1:9944", Path::new("")).expect("accept");
        assert_eq!(
            endpoint,
            OperatorEndpoint::Http(SocketAddr::from(([127, 0, 0, 1], 9944)))
        );
        let endpoint =
            fence_operator_endpoint("http://127.8.19.255:9944", Path::new("")).expect("accept");
        assert!(matches!(endpoint, OperatorEndpoint::Http(_)));
        let endpoint = fence_operator_endpoint("http://[::1]:9944", Path::new("")).expect("accept");
        assert!(matches!(endpoint, OperatorEndpoint::Http(_)));
    }

    #[test]
    fn remote_endpoints_are_refused_at_config_load() {
        // The core fencing test: a remote endpoint -- including one run by a
        // third party -- is refused, never dialled (ADR-044 §1: "Not allowed:
        // a remote RPC endpoint run by someone else").
        for endpoint in [
            "http://192.0.2.1:9944",
            "http://10.0.0.5:9944",
            "https://8.8.8.8:9944",
            "http://control-plane.openinfra.svc:9944",
            // Hostnames are refused even when they would resolve to loopback:
            // a name can resolve anywhere, only literal addresses are fenced.
            "http://localhost:9944",
        ] {
            let error = fence_operator_endpoint(endpoint, Path::new(""))
                .expect_err(&format!("{endpoint} must be refused"));
            assert!(
                error.to_string().contains("refused"),
                "refusal must be explicit: {error}"
            );
        }
    }

    #[test]
    fn unix_socket_endpoints_are_accepted() {
        let endpoint = fence_operator_endpoint("unix:///run/openinfra/node.sock", Path::new(""))
            .expect("accept");
        assert_eq!(
            endpoint,
            OperatorEndpoint::Unix(PathBuf::from("/run/openinfra/node.sock"))
        );
        assert!(fence_operator_endpoint("unix://relative.sock", Path::new("")).is_err());
    }

    #[test]
    fn websocket_endpoints_are_refused_in_this_slice() {
        let error =
            fence_operator_endpoint("ws://127.0.0.1:9944", Path::new("")).expect_err("refuse");
        assert!(error.to_string().contains("WebSocket"));
        let error =
            fence_operator_endpoint("wss://127.0.0.1:9944", Path::new("")).expect_err("refuse");
        assert!(error.to_string().contains("WebSocket"));
    }

    #[test]
    fn https_requires_a_configured_ca_and_refuses_insecure_fallback() {
        // No CA configured: refused (fail-closed, no insecure path).
        let error =
            fence_operator_endpoint("https://127.0.0.1:9944", Path::new("")).expect_err("refuse");
        assert!(error.to_string().contains("operator_node_tls_ca_path"));
        // CA configured but not a file: refused.
        let error =
            fence_operator_endpoint("https://127.0.0.1:9944", Path::new("/nonexistent/ca.pem"))
                .expect_err("refuse");
        assert!(error.to_string().contains("not a readable file"));
    }

    #[test]
    fn malformed_endpoints_are_refused() {
        for endpoint in [
            "",
            "127.0.0.1:9944",
            "http://127.0.0.1",
            "http://127.0.0.1:port",
            "gopher://127.0.0.1",
        ] {
            assert!(
                fence_operator_endpoint(endpoint, Path::new("")).is_err(),
                "{endpoint:?} must be refused"
            );
        }
    }

    // --- ADR-048 §2 TLS provider -------------------------------------------

    #[test]
    fn operator_tls_provider_limits_key_exchange_to_adr048_groups() {
        use rustls::NamedGroup;
        let provider = agent_tls::openinfra_crypto_provider();
        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert!(
            groups.contains(&NamedGroup::X25519),
            "X25519 must stay available: {groups:?}"
        );
        for group in &groups {
            assert!(
                matches!(group, NamedGroup::X25519 | NamedGroup::X25519MLKEM768),
                "ADR-048 §1 prohibits the {group:?} key-exchange group"
            );
        }
        // X25519MLKEM768 is kept wherever the backend offers it (ADR-048 §2
        // settled Open question 2: hybrid stays in the allow-list).
        let backend_offers_hybrid = rustls::crypto::aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519MLKEM768);
        if backend_offers_hybrid {
            assert!(
                groups.contains(&NamedGroup::X25519MLKEM768),
                "X25519MLKEM768 must be kept where the backend offers it: {groups:?}"
            );
        }
    }

    #[test]
    fn operator_tls_provider_verifies_ed25519_only() {
        use rustls::SignatureScheme;
        let provider = agent_tls::openinfra_crypto_provider();
        // The mapping is what rustls consults for certificate-chain and
        // handshake signature verification: ED25519 and nothing else -- no
        // ECDSA_NISTP256_SHA256 (webpki's default, and a NIST-curve
        // signature ADR-048 §1 prohibits), no RSA schemes.
        assert_eq!(provider.signature_verification_algorithms.mapping.len(), 1);
        let (scheme, algs) = &provider.signature_verification_algorithms.mapping[0];
        assert_eq!(*scheme, SignatureScheme::ED25519);
        assert_eq!(algs.len(), 1);
        assert_eq!(provider.signature_verification_algorithms.all.len(), 1);
    }

    #[test]
    fn operator_tls_provider_offers_tls13_aead_suites_only() {
        let provider = agent_tls::openinfra_crypto_provider();
        assert!(!provider.cipher_suites.is_empty());
        for suite in &provider.cipher_suites {
            assert!(
                matches!(
                    suite.suite(),
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                        | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                        | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                ),
                "only TLS 1.3 AEAD suites are offered, got {:?}",
                suite.suite()
            );
        }
    }

    // --- HTTP/1.1 JSON-RPC transport against a local test server -----------

    #[tokio::test]
    async fn json_rpc_over_loopback_http_round_trips() {
        // A canned JSON-RPC server on loopback: exercises the fenced transport
        // end to end (HTTP request shape, response parsing, result extraction)
        // without a chain node.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // The transport opens one connection per JSON-RPC call
            // (Connection: close), and `finalized_head` makes two calls --
            // the server must keep accepting.
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(read) = socket.read(&mut buf).await else {
                    break;
                };
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                assert!(request.starts_with("POST / HTTP/1.1"), "{request}");
                assert!(request.contains("Content-Type: application/json"));
                let body = if request.contains("chain_getFinalizedHead") {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}"#
                        .to_string()
                } else if request.contains("chain_getHeader") {
                    r#"{"jsonrpc":"2.0","id":2,"result":{"number":"0x2a","hash":"0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20","parentHash":"0x00","stateRoot":"0x00","extrinsicsRoot":"0x00"}}"#
                        .to_string()
                } else {
                    panic!("unexpected method in {request}");
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let endpoint = fence_operator_endpoint(&format!("http://{addr}"), Path::new("")).unwrap();
        let source = OperatorNodeSource {
            endpoint,
            tls_ca_path: PathBuf::new(),
            genesis_hash: [0u8; 32],
            expected: ExpectedRuntimeVersion {
                spec_version: 14,
                transaction_version: 7,
            },
            max_finality_lag: 20,
            max_finality_stale: Duration::from_secs(60),
            next_id: AtomicU64::new(1),
            tracker: Arc::new(Mutex::new(FinalityTracker::new())),
            submit_ledger: crate::submit::SubmitLedger::default(),
        };
        let head = source.finalized_head().await.expect("finalized head");
        assert_eq!(head.hash[0], 0x01);
        assert_eq!(head.hash[31], 0x20);
    }

    /// D1 (PR #273 review): the operator source measures the wall-clock half
    /// of ADR-044 §5's gate too -- `lag_status` reports a staleness `Some`
    /// (fresh right after the first observation), not the old hard `None`.
    /// The growth/reset semantics themselves are pinned by FinalityTracker's
    /// own tests in verifier.rs.
    #[tokio::test]
    async fn operator_lag_status_reports_wall_clock_staleness() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake node");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(read) = socket.read(&mut buf).await else {
                    break;
                };
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                let body = if request.contains("chain_getFinalizedHead") {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}"#
                        .to_string()
                } else if request.contains("chain_getHeader") {
                    r#"{"jsonrpc":"2.0","id":2,"result":{"number":"0x2a","hash":"0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20","parentHash":"0x00","stateRoot":"0x00","extrinsicsRoot":"0x00"}}"#
                        .to_string()
                } else {
                    break;
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let endpoint = fence_operator_endpoint(&format!("http://{addr}"), Path::new("")).unwrap();
        let source = OperatorNodeSource {
            endpoint,
            tls_ca_path: PathBuf::new(),
            genesis_hash: [0u8; 32],
            expected: ExpectedRuntimeVersion {
                spec_version: 14,
                transaction_version: 7,
            },
            max_finality_lag: 20,
            max_finality_stale: Duration::from_secs(60),
            next_id: AtomicU64::new(1),
            tracker: Arc::new(Mutex::new(FinalityTracker::new())),
            submit_ledger: crate::submit::SubmitLedger::default(),
        };
        let lag = source.lag_status().await.expect("lag status");
        assert_eq!(lag.finalized.number, 42, "the finalized head's number");
        assert_eq!(lag.announced.map(|head| head.number), Some(42));
        let staleness = lag
            .finalized_head_stale
            .expect("D1: the operator source must report wall-clock staleness, not None");
        assert!(
            staleness < Duration::from_secs(5),
            "a fresh observation must report a fresh head: {staleness:?}"
        );
    }

    #[test]
    fn http_response_parsing_refuses_bad_status_and_encodings() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_http_body(ok).unwrap(), "{}");
        let refused = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}";
        assert!(parse_http_body(refused).is_err());
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(parse_http_body(chunked).is_err());
        let no_terminator = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n";
        assert!(parse_http_body(no_terminator).is_err());
    }

    #[test]
    fn parse_account_index_accepts_numbers_and_hex_strings() {
        assert_eq!(parse_account_index(&serde_json::json!(7)).unwrap(), 7);
        assert_eq!(parse_account_index(&serde_json::json!("0x1a")).unwrap(), 26);
        assert!(parse_account_index(&serde_json::json!(null)).is_err());
        assert!(parse_account_index(&serde_json::json!("not-a-number")).is_err());
    }
}
