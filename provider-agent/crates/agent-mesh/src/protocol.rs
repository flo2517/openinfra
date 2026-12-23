//! The helper's three verbs, as one JSON line each way over a local socket.
//!
//! Nothing here names an interface or an overlay address: the helper derives
//! both, so a compromised Agent cannot choose them.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use crate::secret::Key;

/// The largest message either side reads.
pub const MAX_MESSAGE: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub public_key: Key,
    pub slot: u8,
    pub endpoint: Option<SocketAddr>,
    /// Never optional: every pair of members has one (ADR-065 §4), and the
    /// helper brings up no peer without it.
    pub preshared_key: Key,
    /// Stop sending to the address the interface has for this peer, unless a
    /// handshake with it is recent.
    #[serde(default)]
    pub forget_endpoint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Attach {
        lease_id: u64,
        container_id: String,
        slot: u8,
        listen_port: u16,
        private_key: Key,
    },
    /// Replaces the whole peer set.
    SetPeers {
        lease_id: u64,
        container_id: String,
        peers: Vec<Peer>,
    },
    Detach {
        lease_id: u64,
        container_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handshake {
    pub public_key: Key,
    /// Seconds since the Unix epoch; `None` if there never was one.
    pub at: Option<u64>,
    /// Where the interface sends to this peer now.
    #[serde(default)]
    pub endpoint: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub error: Option<String>,
    /// Filled by `SetPeers`.
    #[serde(default)]
    pub handshakes: Vec<Handshake>,
}

/// Reads up to the first newline, the end of the stream or [`MAX_MESSAGE`]
/// bytes, into one buffer that is wiped when dropped. A request holds keys, so
/// nothing else may buffer it.
pub(crate) async fn read_line(
    stream: &mut (impl AsyncRead + Unpin),
) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(vec![0u8; MAX_MESSAGE as usize]);
    let mut length = 0;
    while length < buffer.len() {
        let read = stream.read(&mut buffer[length..]).await?;
        let end = buffer[length..length + read]
            .iter()
            .position(|&b| b == b'\n');
        if let Some(end) = end {
            length += end + 1;
            break;
        }
        if read == 0 {
            break;
        }
        length += read;
    }
    buffer.truncate(length);
    Ok(buffer)
}

#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("mesh helper unreachable: {0}")]
    Io(#[from] std::io::Error),
    #[error("mesh helper sent an unreadable reply: {0}")]
    Reply(#[from] serde_json::Error),
    #[error("mesh helper did not answer in time")]
    Timeout,
    #[error("mesh helper refused: {0}")]
    Refused(String),
}

/// The Agent's end: one connection per request.
pub struct HelperClient {
    socket: PathBuf,
    timeout: Duration,
}

impl HelperClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            timeout: Duration::from_secs(30),
        }
    }

    pub async fn call(&self, request: &Request) -> Result<Vec<Handshake>, CallError> {
        let exchange = async {
            let mut stream = UnixStream::connect(&self.socket).await?;
            // Sized up front: growing would leave copies of the keys behind.
            let mut line = Zeroizing::new(Vec::with_capacity(MAX_MESSAGE as usize));
            serde_json::to_writer(&mut *line, request)?;
            line.push(b'\n');
            stream.write_all(&line).await?;
            let reply = read_line(&mut stream).await?;
            let response: Response = serde_json::from_slice(&reply)?;
            match response.error {
                Some(error) => Err(CallError::Refused(error)),
                None => Ok(response.handshakes),
            }
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| CallError::Timeout)?
    }
}
