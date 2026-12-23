//! The Agent's validator allowlist from the finalized chain (ADR-013
//! amendment §1). With a chain client, the active validator set on chain is
//! the only authority; the Control Plane's heartbeat push is ignored. The last
//! finalized list is kept on disk (EP3), so a restart without chain access
//! still has it. A missing, corrupt, or foreign copy is logged, never fatal.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_chain::ChainVerifier;
use tracing::{error, info, warn};

use crate::mtls::ValidatorAllowlist;

/// How often the finalized active set is read again.
const CHAIN_ALLOWLIST_INTERVAL: Duration = Duration::from_secs(30);

/// The largest copy read back: 256 validators of 65 bytes, with room.
const MAX_LIST_FILE_BYTES: u64 = 64 * 1024;

/// Reads the persisted list. The first line is `binding <hex>` (see
/// `binding_for`): a list with another binding is refused. Then one 64-character hex key per
/// line. `Ok(None)` when there is no file. The file must be a trusted one
/// (agent-core's trusted-file rule); anything else is an error.
pub fn load_persisted(path: &Path, binding: [u8; 32]) -> Result<Option<Vec<[u8; 32]>>, String> {
    let text = match agent_core::trusted_file::read_trusted(path, MAX_LIST_FILE_BYTES) {
        Ok(text) => text,
        Err(agent_core::trusted_file::TrustedFileError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None)
        }
        Err(err) => return Err(err.to_string()),
    };
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let header = lines
        .next()
        .and_then(|line| line.strip_prefix("binding "))
        .and_then(decode_hex_key)
        .ok_or_else(|| format!("{}: no binding header", path.display()))?;
    if header != binding {
        return Err(format!("{}: written for another chain", path.display()));
    }
    let mut keys = Vec::new();
    for line in lines {
        keys.push(
            decode_hex_key(line)
                .ok_or_else(|| format!("{}: a line is not a 32-byte hex key", path.display()))?,
        );
    }
    Ok(Some(keys))
}

/// Writes the list atomically: a 0600 temporary file, synced, then renamed.
pub fn persist(path: &Path, binding: [u8; 32], keys: &[[u8; 32]]) -> std::io::Result<()> {
    let mut text = format!("binding {}\n", encode_hex_key(&binding));
    for key in keys {
        text.push_str(&encode_hex_key(key));
        text.push('\n');
    }
    let tmp: PathBuf = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

/// The chain the on-disk copy is tied to. With the light client it is the genesis
/// part of its spec file, known before any sync, so a restart with no chain access
/// still loads the copy (EP3), and a spec whose properties or boot nodes changed
/// does too. Otherwise it is the chain's genesis hash. One process uses one of the
/// two, never both: a copy written under one would be refused under the other.
/// `None` when it is not known: the copy is then neither loaded nor written.
pub async fn binding_for(
    verifier: &dyn ChainVerifier,
    spec_genesis: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    match spec_genesis {
        Some(binding) => Some(binding),
        None => verifier.signing_genesis_hash().await.ok(),
    }
}

/// Loads the persisted list (when it has a binding), then reads the finalized
/// set every `CHAIN_ALLOWLIST_INTERVAL`. The guards on each read (KV2, KV4):
/// a read whose head is older than the last one is ignored; an empty read
/// never replaces a non-empty list (a renamed pallet after an upgrade reads
/// as empty), and the last list stays in force and is logged as an error.
/// The file is written only when the set changes (KV3), off the async runtime.
pub fn spawn(
    verifier: Arc<dyn ChainVerifier>,
    allowlist: ValidatorAllowlist,
    path: PathBuf,
    spec_genesis: Option<[u8; 32]>,
) {
    let state = Arc::new(Mutex::new(ReadState::default()));
    tokio::spawn(async move {
        // The on-disk copy is loaded once, on the first tick at which its binding is
        // known. Until then each tick logs that it is waiting. Nothing blocks the start.
        let mut loaded = false;
        let mut ticker = tokio::time::interval(CHAIN_ALLOWLIST_INTERVAL);
        loop {
            ticker.tick().await;
            if !loaded {
                match binding_for(verifier.as_ref(), spec_genesis).await {
                    Some(binding) => {
                        loaded = true;
                        match load_persisted(&path, binding) {
                            Ok(Some(keys)) => {
                                if allowlist.set_from_saved(keys.clone()) {
                                    info!(count = keys.len(), "validator allowlist: loaded the last finalized list from disk");
                                } else {
                                    info!("validator allowlist: the chain has already answered; the saved copy is not loaded");
                                }
                            }
                            Ok(None) => {}
                            Err(err) => warn!(error = %err, "validator allowlist: the on-disk copy is unusable; starting empty, refilled from the chain"),
                        }
                    }
                    None => info!(
                        "validator allowlist: waiting for the chain's genesis before loading the on-disk copy; the list is refilled from the chain meanwhile"
                    ),
                }
            }
            let head = match verifier.finalized_head().await {
                Ok(head) => head,
                Err(err) => {
                    warn!(error = %err, "validator allowlist: the finalized head could not be read; keeping the last list");
                    continue;
                }
            };
            if state
                .lock()
                .map(|st| head.number < st.last_head)
                .unwrap_or(false)
            {
                warn!(
                    head = head.number,
                    "validator allowlist: an older finalized head was read; ignoring that read"
                );
                continue;
            }
            let keys = match verifier.read_active_validator_set().await {
                Ok(keys) => keys,
                Err(err) => {
                    warn!(error = %err, "validator allowlist: the finalized validator set could not be read; keeping the last list");
                    continue;
                }
            };
            if keys.is_empty() && allowlist.admitted_count() > 0 {
                error!("validator allowlist: the finalized validator set reads as empty; keeping the last non-empty list (check the pallet name after an upgrade)");
                continue;
            }
            if let Ok(mut st) = state.lock() {
                st.last_head = head.number;
            }
            let changed = allowlist.chain_keys_differ(&keys);
            allowlist.set_from_chain(keys.clone());
            if !changed {
                continue;
            }
            if let Some(binding) = binding_for(verifier.as_ref(), spec_genesis).await {
                let (path, keys) = (path.clone(), keys);
                let result =
                    tokio::task::spawn_blocking(move || persist(&path, binding, &keys)).await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        warn!(error = %err, "validator allowlist: could not persist the finalized list")
                    }
                    Err(err) => warn!(error = %err, "validator allowlist: the persist task failed"),
                }
            }
        }
    });
}

#[derive(Default)]
struct ReadState {
    last_head: u64,
}

fn encode_hex_key(key: &[u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex_key(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0u8; 32];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("chain-allowlist-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("validator-set.txt")
    }

    #[test]
    fn a_persisted_list_round_trips() {
        let path = temp_path("roundtrip");
        let keys = vec![[0x11u8; 32], [0xabu8; 32]];
        persist(&path, [0x77u8; 32], &keys).unwrap();
        assert_eq!(load_persisted(&path, [0x77u8; 32]).unwrap(), Some(keys));
    }

    #[test]
    fn a_missing_file_is_no_list_not_an_error() {
        let path = temp_path("missing");
        let _ = std::fs::remove_file(&path);
        assert_eq!(load_persisted(&path, [0x77u8; 32]).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_written_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        persist(&path, [0x77u8; 32], &[[0x12u8; 32]]).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_corrupt_line_is_an_error_never_a_partial_list() {
        let path = temp_path("corrupt");
        std::fs::write(
            &path,
            format!(
                "binding {}\n{}\nnot-a-key\n",
                encode_hex_key(&[0x77u8; 32]),
                encode_hex_key(&[0x22u8; 32])
            ),
        )
        .unwrap();
        assert!(load_persisted(&path, [0x77u8; 32]).is_err());
    }

    /// EP3 with the light client: the binding comes from the spec file alone, so the
    /// copy loads before any sync. The fake panics if the chain is asked.
    #[tokio::test]
    async fn the_light_clients_binding_needs_no_answer_from_the_chain() {
        let chain = crate::float::tests::FakeVerifier { storage: None };
        assert_eq!(
            binding_for(&chain, Some([0x09; 32])).await,
            Some([0x09; 32])
        );
    }

    #[test]
    fn a_list_from_another_chain_is_refused() {
        let path = temp_path("other-chain");
        persist(&path, [0x01u8; 32], &[[0x02u8; 32]]).unwrap();
        assert!(load_persisted(&path, [0x03u8; 32]).is_err());
    }

    #[test]
    fn a_chain_list_is_admitted_after_the_push_ttl() {
        let allowlist = ValidatorAllowlist::new();
        allowlist.enable_chain_authority();
        let now = std::time::Instant::now();
        allowlist.set_from_chain([[0x33u8; 32]]);
        let much_later = now + Duration::from_secs(3600);
        assert!(allowlist.contains_at(&[0x33u8; 32], much_later));
    }

    #[test]
    fn the_control_plane_push_is_ignored_with_a_chain_client() {
        let allowlist = ValidatorAllowlist::new();
        allowlist.enable_chain_authority();
        allowlist.set([[0x44u8; 32]]);
        assert!(!allowlist.contains(&[0x44u8; 32]));
    }

    #[test]
    fn the_push_still_works_without_a_chain_client() {
        let allowlist = ValidatorAllowlist::new();
        allowlist.set([[0x55u8; 32]]);
        assert!(allowlist.contains(&[0x55u8; 32]));
    }
}
