//! The helper's three verbs, as one JSON line each way over a local socket.
//!
//! Nothing here names an interface or an overlay address: the helper derives
//! both, so a compromised Agent cannot choose them.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::secret::Key;

/// The largest message either side reads.
pub const MAX_MESSAGE: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub public_key: Key,
    pub slot: u8,
    pub endpoint: Option<SocketAddr>,
    pub preshared_key: Option<Key>,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub error: Option<String>,
    /// Filled by `SetPeers`.
    #[serde(default)]
    pub handshakes: Vec<Handshake>,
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
            let mut line = serde_json::to_vec(request)?;
            line.push(b'\n');
            stream.write_all(&line).await?;
            let mut reply = String::new();
            BufReader::new(stream.take(MAX_MESSAGE))
                .read_line(&mut reply)
                .await?;
            let response: Response = serde_json::from_str(&reply)?;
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
