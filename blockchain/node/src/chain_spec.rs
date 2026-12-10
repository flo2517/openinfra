use openinfra_runtime::{interface::AccountId, WASM_BINARY};
use polkadot_sdk::{
    sc_service::{ChainType, Properties},
    *,
};

pub type ChainSpec = sc_service::GenericChainSpec;

fn properties() -> Properties {
    let mut properties = Properties::new();
    properties.insert("tokenDecimals".to_string(), 0.into());
    properties.insert("tokenSymbol".to_string(), "OINF".into());
    properties
}

pub fn development_chain_spec() -> Result<ChainSpec, String> {
    chain_spec(
        "OpenInfra Development",
        "openinfra-dev",
        ChainType::Development,
        vec![(
            sp_keyring::Sr25519Keyring::Alice.public().into(),
            sp_keyring::Ed25519Keyring::Alice.public().into(),
        )],
    )
}

pub fn local_testnet_chain_spec() -> Result<ChainSpec, String> {
    chain_spec(
        "OpenInfra Local Testnet",
        "openinfra-local",
        ChainType::Local,
        vec![
            (
                sp_keyring::Sr25519Keyring::Alice.public().into(),
                sp_keyring::Ed25519Keyring::Alice.public().into(),
            ),
            (
                sp_keyring::Sr25519Keyring::Bob.public().into(),
                sp_keyring::Ed25519Keyring::Bob.public().into(),
            ),
        ],
    )
}

fn chain_spec(
    name: &str,
    id: &str,
    chain_type: ChainType,
    authorities: Vec<(
        sp_consensus_aura::sr25519::AuthorityId,
        sp_consensus_grandpa::AuthorityId,
    )>,
) -> Result<ChainSpec, String> {
    let public_key_path = std::env::var("OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE")
        .map_err(|_| "OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE is required".to_string())?;
    let encoded = std::fs::read_to_string(&public_key_path)
        .map_err(|error| format!("read development sudo public key: {error}"))?;
    let decoded = hex::decode(encoded.trim())
        .map_err(|error| format!("decode development sudo public key: {error}"))?;
    let public_key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| "development sudo public key must contain 32 bytes".to_string())?;
    let sudo_account = AccountId::from(public_key);

    // Issue #312 (bridge-signer nonce contention): the dev funding
    // tooling (deployments/scripts/fund-dev-providers.sh and
    // bootstrap-network-validators.sh, both via `controlplane-admin
    // fund-account`) signs with its OWN genesis-endowed account instead
    // of the bridge/sudo key above, so funding transfers no longer race
    // the Control Plane's bridge-key submissions for one account's
    // nonce sequence. The funder's public key is read from
    // OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE when set -- the Compose dev
    // stack sets it (deployments/docker-compose.yml, mounted from the
    // funder-public.hex generate-dev-certs.sh generates next to the
    // bridge key); when it is unset the genesis is exactly the
    // bridge-only one it was before (the other spec consumers -- the CI
    // benchmark job, the standalone deployments/local/blockchain-testnet
    // stack -- leave it unset and are unaffected). The funder is an
    // ordinary account -- no sudo, no pallet origin -- it exists solely
    // to hold the dev funding float.
    let mut funder_account: Option<AccountId> = None;
    if let Ok(public_key_path) = std::env::var("OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE") {
        funder_account = Some(
            account_from_public_key_file(&public_key_path)
                .map_err(|error| format!("development funder public key: {error}"))?,
        );
    }

    // The dev genesis endowments: the bridge/sudo account always, the
    // issue #312 funder account when its public key was provided. Both
    // receive the same 1,000,000-unit float the funding scripts already
    // budget against.
    let mut balance_endowments = vec![serde_json::json!([sudo_account.clone(), 1_000_000])];
    if let Some(funder_account) = funder_account {
        balance_endowments.push(serde_json::json!([funder_account, 1_000_000]));
    }

    let aura_authorities: Vec<_> = authorities.iter().map(|(aura, _)| aura.clone()).collect();
    let grandpa_authorities: Vec<_> = authorities
        .iter()
        .map(|(_, grandpa)| (grandpa.clone(), 1))
        .collect();

    Ok(ChainSpec::builder(
        WASM_BINARY.ok_or("development runtime WASM is unavailable")?,
        Default::default(),
    )
    .with_name(name)
    .with_id(id)
    .with_chain_type(chain_type)
    .with_genesis_config_preset_name(sp_genesis_builder::DEV_RUNTIME_PRESET)
    .with_genesis_config_patch(serde_json::json!({
        "sudo": { "key": sudo_account },
        "balances": { "balances": balance_endowments },
        "aura": { "authorities": aura_authorities },
        "grandpa": { "authorities": grandpa_authorities }
    }))
    .with_properties(properties())
    .build())
}

/// Reads a 32-byte hex public key from `path` and returns it as an
/// `AccountId` -- the dev chain specs' public-key-file idiom. The sudo
/// key (required, read inline above) and the issue #312 funder key
/// (optional) both go through this shape; factored out so the funder's
/// parsing is unit-testable without the node's WASM runtime (see the
/// tests below).
fn account_from_public_key_file(path: &str) -> Result<AccountId, String> {
    let encoded =
        std::fs::read_to_string(path).map_err(|error| format!("read public key file: {error}"))?;
    let decoded =
        hex::decode(encoded.trim()).map_err(|error| format!("decode public key file: {error}"))?;
    // The length is captured BEFORE try_into() moves `decoded` -- the error
    // path formats it, and a post-move borrow would not compile (E0382).
    let length = decoded.len();
    let public_key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| format!("public key file must contain 32 bytes, got {length}"))?;
    Ok(AccountId::from(public_key))
}

#[cfg(test)]
mod tests {
    use super::{account_from_public_key_file, AccountId};

    // write_key_file stages a public-key file under the system temp dir,
    // named per test case plus this process's id so parallel test threads
    // never collide.
    fn write_key_file(name: &str, contents: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "openinfra-chain-spec-{name}-{}.hex",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write the temp key file");
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn account_from_public_key_file_accepts_32_hex_bytes_with_a_trailing_newline() {
        // The trailing newline is the real shape: generate-dev-certs.sh
        // writes the public half with `xxd -p -c 64 > file`.
        let path = write_key_file("valid", &format!("{}\n", "ab".repeat(32)));
        let account =
            account_from_public_key_file(&path).expect("a valid 32-byte hex key file parses");
        assert_eq!(account, AccountId::from([0xAB; 32]));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn account_from_public_key_file_rejects_a_wrong_length_key() {
        let path = write_key_file("short", &"ab".repeat(31));
        assert!(account_from_public_key_file(&path).is_err());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn account_from_public_key_file_rejects_non_hex() {
        let path = write_key_file("nonhex", &"zz".repeat(32));
        assert!(account_from_public_key_file(&path).is_err());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn account_from_public_key_file_rejects_a_missing_file() {
        assert!(
            account_from_public_key_file("/nonexistent/openinfra-chain-spec-test.hex").is_err()
        );
    }
}
