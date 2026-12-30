//! The key and address a storage node of an image must have (ADR-077, RH3).
//!
//! The tenant's layer part names the nodes by account and address. The key a node must present
//! is not taken from the part: it is the one the finalized provider registry holds for that
//! account, and a suspended or removed provider is refused. The address is checked against the
//! public-address rule before anything is dialled (the same rule the mailbox locators use).

use std::net::{IpAddr, SocketAddr};

use crate::bond::providers_storage_key;
use crate::delivery::non_public_address_reason;
use crate::verifier::ChainVerifier;

/// `pallet-provider-registry::ProviderStatus`: suspended and removed (pinned by the Control Plane).
pub const PROVIDER_STATUS_SUSPENDED: u8 = 3;
pub const PROVIDER_STATUS_REMOVED: u8 = 4;
/// A provider record: owner (32) + public key (32) + status (1).
const PROVIDER_RECORD_LEN: usize = 65;

/// Why a node's key or address is refused. The reason never carries a key.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NodeKeyError {
    #[error("the account is not a registered provider")]
    NotRegistered,
    #[error("the provider record has the wrong size")]
    Record,
    #[error("the provider is suspended or removed")]
    Inactive,
    #[error("the chain read failed")]
    Chain,
}

/// The public key a node must present, from its provider record at the finalized head.
pub fn pinned_key_from_record(record: &[u8]) -> Result<[u8; 32], NodeKeyError> {
    if record.len() != PROVIDER_RECORD_LEN {
        return Err(NodeKeyError::Record);
    }
    let status = record[64];
    if status == PROVIDER_STATUS_SUSPENDED || status >= PROVIDER_STATUS_REMOVED {
        return Err(NodeKeyError::Inactive);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&record[32..64]);
    Ok(key)
}

/// The key a node of `account` must present, read at the finalized head.
pub async fn storage_node_key(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
) -> Result<[u8; 32], NodeKeyError> {
    match verifier
        .read_storage_finalized(&providers_storage_key(account))
        .await
    {
        Ok(None) => Err(NodeKeyError::NotRegistered),
        Ok(Some(record)) => pinned_key_from_record(&record),
        Err(_) => Err(NodeKeyError::Chain),
    }
}

/// A node's address as a socket address, if it is a literal public IP. Hostnames are refused for
/// now: resolving them is the same question as the mailbox locators, and it is settled there
/// first (every answer must be public, and the dial goes to the checked address).
pub fn check_node_address(address: &str) -> Result<SocketAddr, String> {
    check_node_address_with(address, false)
}

/// [`check_node_address`], with the dev switch `allow_non_public_locators_dev` (the same one the
/// delivery locators use). Off, the check is the same. On, a non-public address is accepted with
/// a warning, and only for a dev or E2E stack.
pub fn check_node_address_with(
    address: &str,
    allow_non_public: bool,
) -> Result<SocketAddr, String> {
    let socket: SocketAddr = address
        .parse()
        .map_err(|_| "the node address is not an IP and port".to_string())?;
    let ip: IpAddr = socket.ip();
    match non_public_address_reason(ip) {
        Some(reason) if allow_non_public => {
            tracing::warn!(
                %address,
                %reason,
                "allow_non_public_locators_dev is set: dialling a NON-PUBLIC storage node address -- dev/E2E opt-in only, never in production"
            );
            Ok(socket)
        }
        Some(reason) => Err(format!("the node address is not public: {reason}")),
        None => Ok(socket),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_key_is_the_record_key_of_an_active_provider() {
        let mut record = vec![1u8; 32];
        record.extend_from_slice(&[7u8; 32]);
        record.push(0);
        assert_eq!(pinned_key_from_record(&record).unwrap(), [7u8; 32]);
    }

    #[test]
    fn a_suspended_removed_or_malformed_record_is_refused() {
        let mut record = vec![1u8; 32];
        record.extend_from_slice(&[7u8; 32]);
        record.push(PROVIDER_STATUS_SUSPENDED);
        assert_eq!(pinned_key_from_record(&record), Err(NodeKeyError::Inactive));
        *record.last_mut().unwrap() = PROVIDER_STATUS_REMOVED;
        assert_eq!(pinned_key_from_record(&record), Err(NodeKeyError::Inactive));
        assert_eq!(
            pinned_key_from_record(&record[..64]),
            Err(NodeKeyError::Record)
        );
    }

    #[test]
    fn only_public_literal_addresses_are_dialled() {
        assert!(check_node_address("93.184.216.34:7000").is_ok());
        assert!(check_node_address("127.0.0.1:7000").is_err());
        assert!(check_node_address("10.0.0.5:7000").is_err());
        assert!(check_node_address("169.254.169.254:80").is_err());
        assert!(check_node_address("node.example:7000").is_err());
    }
}

#[cfg(test)]
mod dev_switch_tests {
    use super::*;

    #[test]
    fn a_loopback_node_address_is_refused_unless_the_dev_switch_is_on() {
        assert!(check_node_address_with("127.0.0.1:28101", false)
            .unwrap_err()
            .contains("not public"));
        assert_eq!(
            check_node_address_with("127.0.0.1:28101", true).unwrap(),
            "127.0.0.1:28101".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn a_public_node_address_passes_with_the_switch_off_or_on() {
        let public = "8.8.8.8:443";
        assert!(check_node_address_with(public, false).is_ok());
        assert!(check_node_address_with(public, true).is_ok());
    }
}
