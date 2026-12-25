//! ADR-027 Amendment 1: the Portals an Agent takes commands from are named
//! explicitly, by the Ed25519 public key each one presents as its mTLS client
//! identity. A certificate chain says who issued a certificate, not which role
//! its holder has, so the Agent never infers a Portal from a CA.

use crate::trusted_file::{read_trusted, TrustedFileError};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Upper bound on pinned keys, so the set stays small: the ADR-064 endpoint
/// list is bounded too, and rotation needs only a few spare entries.
pub const MAX_PORTAL_KEYS: usize = 32;

/// Upper bound on the size of a `portal_keys_file`.
const MAX_PORTAL_KEYS_FILE_BYTES: u64 = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PortalKeyError {
    #[error("{source_name}: a Portal key must be 64 hexadecimal characters (a raw Ed25519 public key), got {value:?}")]
    Malformed { source_name: String, value: String },
    #[error("portal_keys_file: {0}")]
    File(#[source] TrustedFileError),
    #[error("{count} Portal keys configured; the maximum is {MAX_PORTAL_KEYS}")]
    TooMany { count: usize },
    #[error("control_plane.portals: {0}")]
    Groups(&'static str),
}

/// ADR-064 Amendment 2: one Portal, by its pinned keys and the chain account
/// that signs its leases.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalGroup {
    /// The account as 64 hexadecimal characters.
    pub account: String,
    pub keys: Vec<String>,
    /// This Portal's addresses among `control_plane.endpoints`. The Agent sends
    /// an address only what concerns its account's workloads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    /// The name these addresses' certificate must carry. Needed with
    /// `endpoints`, and different from every other group's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// The CA that signs it, in place of `TLS_CA_FILE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

pub(crate) fn parse_account(value: &str) -> Option<[u8; 32]> {
    hex::decode(value.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
}

/// On which workloads and volumes a pinned key may act (ADR-064 Amendment 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalRight {
    /// No account is named: one Portal, as before the amendment.
    Any,
    /// Only those of leases whose consumer is this account.
    Account([u8; 32]),
    /// None: the key is not pinned.
    Nobody,
}

/// The pinned Portal public keys. Empty means no Portal may command the Agent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortalKeys(HashMap<[u8; 32], Option<[u8; 32]>>);

impl PortalKeys {
    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.0.contains_key(key)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.0.keys()
    }

    /// The keys of this set that `other` does not hold.
    pub fn not_in<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a [u8; 32]> {
        self.0.keys().filter(|key| !other.0.contains_key(*key))
    }

    /// Whether the keys are grouped by the account each Portal signs with.
    pub fn is_grouped(&self) -> bool {
        self.0.values().any(Option::is_some)
    }

    pub fn right_of(&self, key: &[u8; 32]) -> PortalRight {
        match self.0.get(key) {
            Some(Some(account)) => PortalRight::Account(*account),
            Some(None) => PortalRight::Any,
            None if self.is_empty() || self.is_grouped() => PortalRight::Nobody,
            None => PortalRight::Any,
        }
    }

    /// The union of the inline list and the optional file. The file holds one
    /// key per line; blank lines and lines starting with `#` are ignored.
    /// Any malformed entry is an error: a silently skipped key would look like
    /// a working rotation and fail later.
    pub fn load(inline: &[String], file: Option<&Path>) -> Result<Self, PortalKeyError> {
        let mut keys = HashSet::new();
        for value in inline {
            keys.insert(parse_key("control_plane.portal_keys", value)?);
        }
        if let Some(path) = file {
            let source_name = path.display().to_string();
            let contents =
                read_trusted(path, MAX_PORTAL_KEYS_FILE_BYTES).map_err(PortalKeyError::File)?;
            for line in contents.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                keys.insert(parse_key(&source_name, line)?);
            }
        }
        if keys.len() > MAX_PORTAL_KEYS {
            return Err(PortalKeyError::TooMany { count: keys.len() });
        }
        Ok(Self(keys.into_iter().map(|key| (key, None)).collect()))
    }

    /// [`Self::load`], or the groups when some are configured. The two forms
    /// are not mixed: a key outside a group would have no account.
    pub fn load_with_groups(
        inline: &[String],
        file: Option<&Path>,
        groups: &[PortalGroup],
    ) -> Result<Self, PortalKeyError> {
        if groups.is_empty() {
            return Self::load(inline, file);
        }
        if !inline.is_empty() || file.is_some() {
            return Err(PortalKeyError::Groups(
                "portal_keys and portal_keys_file cannot be set beside portals",
            ));
        }
        let mut keys = HashMap::new();
        let mut accounts = HashSet::new();
        for group in groups {
            let account = parse_account(&group.account).ok_or(PortalKeyError::Groups(
                "an account must be 64 hexadecimal characters",
            ))?;
            if !accounts.insert(account) {
                return Err(PortalKeyError::Groups("an account is in two groups"));
            }
            if group.keys.is_empty() {
                return Err(PortalKeyError::Groups("a group has no key"));
            }
            for value in &group.keys {
                let key = parse_key("control_plane.portals", value)?;
                if keys.insert(key, Some(account)).is_some() {
                    return Err(PortalKeyError::Groups("a key is listed twice"));
                }
            }
        }
        if keys.len() > MAX_PORTAL_KEYS {
            return Err(PortalKeyError::TooMany { count: keys.len() });
        }
        Ok(Self(keys))
    }
}

impl FromIterator<[u8; 32]> for PortalKeys {
    fn from_iter<I: IntoIterator<Item = [u8; 32]>>(keys: I) -> Self {
        Self(keys.into_iter().map(|key| (key, None)).collect())
    }
}

fn parse_key(source_name: &str, value: &str) -> Result<[u8; 32], PortalKeyError> {
    hex::decode(value.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| PortalKeyError::Malformed {
            source_name: source_name.to_string(),
            // Bounded: a mistaken path (a PEM file) must not be echoed whole.
            value: value.chars().take(80).collect(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(account: u8, keys: &[u8]) -> PortalGroup {
        PortalGroup {
            account: hex::encode([account; 32]),
            keys: keys.iter().map(|key| hex::encode([*key; 32])).collect(),
            endpoints: Vec::new(),
            server_name: None,
            ca_file: None,
        }
    }

    #[test]
    fn groups_give_each_key_its_account() {
        let keys = PortalKeys::load_with_groups(&[], None, &[group(1, &[10, 11]), group(2, &[20])])
            .unwrap();
        assert!(keys.is_grouped());
        assert_eq!(keys.right_of(&[11; 32]), PortalRight::Account([1; 32]));
        assert_eq!(keys.right_of(&[20; 32]), PortalRight::Account([2; 32]));
        assert_eq!(keys.right_of(&[30; 32]), PortalRight::Nobody);

        let flat = PortalKeys::load_with_groups(&[hex::encode([10; 32])], None, &[]).unwrap();
        assert!(!flat.is_grouped());
        assert_eq!(flat.right_of(&[10; 32]), PortalRight::Any);
        assert_eq!(
            PortalKeys::default().right_of(&[10; 32]),
            PortalRight::Nobody
        );
    }

    #[test]
    fn ambiguous_groups_are_refused() {
        for groups in [
            vec![group(1, &[10]), group(1, &[20])],
            vec![group(1, &[10]), group(2, &[10])],
            vec![group(1, &[10, 10])],
            vec![group(1, &[])],
        ] {
            assert!(
                PortalKeys::load_with_groups(&[], None, &groups).is_err(),
                "{groups:?}"
            );
        }
        let flat = [hex::encode([10; 32])];
        assert!(PortalKeys::load_with_groups(&flat, None, &[group(1, &[20])]).is_err());
    }

    fn write_file(path: &Path, contents: &str) {
        std::fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    fn hex_key(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    #[test]
    fn no_configuration_gives_an_empty_set() {
        assert!(PortalKeys::load(&[], None).unwrap().is_empty());
    }

    #[test]
    fn inline_and_file_keys_are_combined() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("portals");
        write_file(
            &path,
            &format!("# next key\n\n{}\n{}\n", hex_key(2), hex_key(1)),
        );
        let keys = PortalKeys::load(&[hex_key(1)], Some(&path)).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&[1; 32]) && keys.contains(&[2; 32]));
    }

    #[test]
    fn malformed_entries_are_refused() {
        for value in ["", "zz", "abcd", &"11".repeat(33)] {
            assert!(
                matches!(
                    PortalKeys::load(&[value.to_string()], None),
                    Err(PortalKeyError::Malformed { .. })
                ),
                "{value:?} must be refused"
            );
        }
    }

    #[test]
    fn a_missing_file_is_an_error_not_an_empty_set() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent");
        assert!(matches!(
            PortalKeys::load(&[], Some(&missing)),
            Err(PortalKeyError::File(_))
        ));
    }

    #[test]
    fn oversized_file_and_oversized_set_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("portals");
        write_file(&path, &"#".repeat(17 * 1024));
        assert!(matches!(
            PortalKeys::load(&[], Some(&path)),
            Err(PortalKeyError::File(_))
        ));
        let many: Vec<String> = (0..=MAX_PORTAL_KEYS as u8).map(hex_key).collect();
        assert!(matches!(
            PortalKeys::load(&many, None),
            Err(PortalKeyError::TooMany { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("portals");
        write_file(&path, &hex_key(1));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(
            PortalKeys::load(&[], Some(&path)),
            Err(PortalKeyError::File(TrustedFileError::Writable { .. }))
        ));
    }
}
