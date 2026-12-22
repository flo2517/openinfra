//! The Agent's validator allowlist from the finalized chain (ADR-013
//! amendment §1). With a chain client, the active validator set on chain is
//! the only authority; the Control Plane's heartbeat push is ignored. The last
//! finalized list is kept on disk (EP3), so a restart without chain access
//! still has it, and a missing or unreadable copy is logged, never fatal.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agent_chain::ChainVerifier;
use tracing::{info, warn};

use crate::mtls::ValidatorAllowlist;

/// How often the finalized active set is read again.
const CHAIN_ALLOWLIST_INTERVAL: Duration = Duration::from_secs(30);

/// Reads the persisted list. The first line is `binding <hex>`, the chain
/// genesis (or the SHA-256 of the chain spec when the genesis is not known):
/// a list with another binding is refused, so a copy from another chain is
/// never loaded. Then one 64-character hex key per line. `Ok(None)` when there
/// is no file; a wrong genesis, a bad line or an unreadable file is an error.
pub fn load_persisted(
    path: &Path,
    chain_genesis: [u8; 32],
) -> Result<Option<Vec<[u8; 32]>>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("read {}: {err}", path.display())),
    };
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let header = lines
        .next()
        .and_then(|line| line.strip_prefix("binding "))
        .and_then(decode_hex_key)
        .ok_or_else(|| format!("{}: no binding header", path.display()))?;
    if header != chain_genesis {
        return Err(format!(
            "{}: written for another chain or chain spec",
            path.display()
        ));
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

/// Writes the list atomically (a temporary file, then a rename), with the
/// binding as its first line.
pub fn persist(path: &Path, chain_genesis: [u8; 32], keys: &[[u8; 32]]) -> std::io::Result<()> {
    let mut text = format!("binding {}\n", encode_hex_key(&chain_genesis));
    for key in keys {
        text.push_str(&encode_hex_key(key));
        text.push('\n');
    }
    let tmp: PathBuf = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// The binding the on-disk copy is tied to: the chain genesis once the source
/// knows it, otherwise the SHA-256 of the chain-spec file. `None` when neither
/// is available: the copy is then neither loaded nor written.
pub fn binding_for(
    verifier: &dyn ChainVerifier,
    spec_file_sha256: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    verifier.genesis_hash().or(spec_file_sha256)
}

/// Loads the persisted list into the allowlist (when it has a binding), then
/// reads the finalized set every `CHAIN_ALLOWLIST_INTERVAL`, persisting each
/// good read under the binding known at that moment. A failed read keeps the
/// last list in force and is logged.
pub fn spawn(
    verifier: Arc<dyn ChainVerifier>,
    allowlist: ValidatorAllowlist,
    path: PathBuf,
    spec_file_sha256: Option<[u8; 32]>,
) {
    match binding_for(verifier.as_ref(), spec_file_sha256) {
        None => info!(
            "validator allowlist: the chain's genesis is not known and no chain spec file binds it; \
             the on-disk copy is neither loaded nor saved"
        ),
        Some(binding) => match load_persisted(&path, binding) {
            Ok(Some(keys)) => {
                info!(count = keys.len(), "validator allowlist: loaded the last finalized list from disk");
                allowlist.set_from_chain(keys);
            }
            Ok(None) => {}
            Err(err) => warn!(error = %err, "validator allowlist: the on-disk copy is unusable; starting empty, refilled from the chain"),
        },
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(CHAIN_ALLOWLIST_INTERVAL);
        loop {
            ticker.tick().await;
            match verifier.read_active_validator_set().await {
                Ok(keys) => {
                    if let Some(binding) = binding_for(verifier.as_ref(), spec_file_sha256) {
                        if let Err(err) = persist(&path, binding, &keys) {
                            warn!(error = %err, "validator allowlist: could not persist the finalized list");
                        }
                    }
                    allowlist.set_from_chain(keys);
                }
                Err(err) => {
                    warn!(error = %err, "validator allowlist: the finalized validator set could not be read; keeping the last list")
                }
            }
        }
    });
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

    #[test]
    fn a_corrupt_line_is_an_error_never_a_partial_list() {
        let path = temp_path("corrupt");
        std::fs::write(
            &path,
            format!(
                "genesis {}\n{}\nnot-a-key\n",
                encode_hex_key(&[0x77u8; 32]),
                encode_hex_key(&[0x22u8; 32])
            ),
        )
        .unwrap();
        assert!(load_persisted(&path, [0x77u8; 32]).is_err());
    }

    #[test]
    fn a_list_bound_to_a_chain_spec_is_refused_for_the_genesis() {
        let path = temp_path("spec-binding");
        persist(&path, [0x09u8; 32], &[[0x0au8; 32]]).unwrap();
        assert!(load_persisted(&path, [0x0bu8; 32]).is_err());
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
        allowlist.set_from_chain([[0x33u8; 32]]);
        assert!(allowlist.contains(&[0x33u8; 32]));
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
