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

/// Environment variable naming the authority file for the public testnet
/// preset. One authority per line: `<aura sr25519 public key hex> <grandpa
/// ed25519 public key hex>`, each 32 bytes. Blank lines and lines starting
/// with `#` are ignored.
pub const PUBLIC_TESTNET_AUTHORITIES_ENV: &str = "OPENINFRA_PUBLIC_TESTNET_AUTHORITIES_FILE";

/// Environment variable giving the account that receives the protocol fees on
/// the public testnet, as 32 bytes of hex. Required: with no treasury account
/// no escrow can be settled (ADR-030), and there is no default because who
/// receives the fees is the network owner's choice.
pub const PUBLIC_TESTNET_TREASURY_ENV: &str = "OPENINFRA_PUBLIC_TESTNET_TREASURY";

/// Environment variable naming the file of the accounts admitted to
/// governance at genesis (ADR-049 Amendment 4), for the public testnet
/// preset. One 32-byte account in hex per line; blank lines and lines
/// starting with `#` are ignored. They still have to register as validators.
pub const PUBLIC_TESTNET_GOVERNANCE_MEMBERS_ENV: &str =
    "OPENINFRA_PUBLIC_TESTNET_GOVERNANCE_MEMBERS_FILE";

/// The same list for the dev and local presets, optional there.
pub const DEV_GOVERNANCE_MEMBERS_ENV: &str = "OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE";

/// The runtime's governance floor (`GovernanceMinActiveValidators`).
const MIN_GOVERNANCE_MEMBERS: usize = 3;

/// The public testnet preset (issue #340). Unlike the dev and local presets
/// it carries no keyring keys, no sudo key and no balance endowment: its
/// authorities come from the operator-supplied file named by
/// [`PUBLIC_TESTNET_AUTHORITIES_ENV`], and genesis allocation stays empty
/// until the allocation decision in ADR-059 (Q11) is made.
pub fn public_testnet_chain_spec() -> Result<ChainSpec, String> {
    refuse_test_clocks(openinfra_runtime::TEST_CLOCKS)?;
    let path = std::env::var(PUBLIC_TESTNET_AUTHORITIES_ENV)
        .map_err(|_| format!("{PUBLIC_TESTNET_AUTHORITIES_ENV} is required"))?;
    let contents = std::fs::read_to_string(&path)
        .map_err(|error| format!("read public testnet authorities: {error}"))?;
    let (allocation, cap) = match std::env::var(PUBLIC_TESTNET_ALLOCATION_ENV) {
        Ok(path) => {
            let cap_text = std::env::var(PUBLIC_TESTNET_ALLOCATION_CAP_ENV).map_err(|_| {
                format!("{PUBLIC_TESTNET_ALLOCATION_CAP_ENV} is required with an allocation file")
            })?;
            let cap: u64 = cap_text
                .trim()
                .parse()
                .map_err(|error| format!("{PUBLIC_TESTNET_ALLOCATION_CAP_ENV}: {error}"))?;
            let contents = std::fs::read_to_string(&path)
                .map_err(|error| format!("read public testnet allocation: {error}"))?;
            (contents, cap)
        }
        Err(_) => (String::new(), 0),
    };
    let members_path = std::env::var(PUBLIC_TESTNET_GOVERNANCE_MEMBERS_ENV)
        .map_err(|_| format!("{PUBLIC_TESTNET_GOVERNANCE_MEMBERS_ENV} is required"))?;
    let members = std::fs::read_to_string(&members_path)
        .map_err(|error| format!("read public testnet governance members: {error}"))?;
    let treasury = std::env::var(PUBLIC_TESTNET_TREASURY_ENV).ok();
    public_testnet_chain_spec_from(&contents, &members, &allocation, cap, treasury.as_deref())
}

/// A public chain must not start with the clocks of a test stack.
fn refuse_test_clocks(test_clocks: bool) -> Result<(), String> {
    if test_clocks {
        return Err("this node is built with test clocks (fast-governance or \
                    fast-challenges): it makes no public testnet spec"
            .into());
    }
    Ok(())
}

/// Builds the public testnet spec from the authority file's contents. Split
/// out from [`public_testnet_chain_spec`] so tests can run without touching
/// process environment.
pub fn public_testnet_chain_spec_from(
    authority_contents: &str,
    member_contents: &str,
    allocation_contents: &str,
    allocation_cap: u64,
    treasury: Option<&str>,
) -> Result<ChainSpec, String> {
    let treasury = treasury.ok_or_else(|| format!("{PUBLIC_TESTNET_TREASURY_ENV} is required"))?;
    let treasury_bytes = decode_32_bytes(treasury.trim())
        .map_err(|error| format!("{PUBLIC_TESTNET_TREASURY_ENV}: {error}"))?;
    refuse_known_key(&treasury_bytes, PUBLIC_TESTNET_TREASURY_ENV)?;
    let treasury = AccountId::from(treasury_bytes);
    let authorities = parse_public_testnet_authorities(authority_contents)?;
    let balances = parse_public_testnet_allocation(allocation_contents, allocation_cap)?;
    // The fee cannot be paid to an account that does not exist, so the
    // treasury must be in the allocation. Nothing is endowed implicitly.
    let treasury_entry = serde_json::json!(treasury);
    if !balances.iter().any(|entry| entry[0] == treasury_entry) {
        return Err(format!(
            "the {PUBLIC_TESTNET_TREASURY_ENV} account must be in the genesis allocation \
             ({PUBLIC_TESTNET_ALLOCATION_ENV}), with at least 1 unit"
        ));
    }

    let members = parse_governance_members(member_contents)?;
    // With no sudo key, governance is the only authority this chain has:
    // fewer members than its floor could never admit another one.
    if members.len() < MIN_GOVERNANCE_MEMBERS {
        return Err(format!(
            "the governance members file lists {} account(s), at least {MIN_GOVERNANCE_MEMBERS} are needed",
            members.len()
        ));
    }

    let aura_authorities: Vec<_> = authorities.iter().map(|(aura, _)| aura.clone()).collect();
    let grandpa_authorities: Vec<_> = authorities
        .iter()
        .map(|(_, grandpa)| (grandpa.clone(), 1))
        .collect();

    Ok(ChainSpec::builder(
        WASM_BINARY.ok_or("runtime WASM is unavailable")?,
        Default::default(),
    )
    .with_name("OpenInfra Public Testnet")
    .with_id("openinfra-testnet")
    .with_chain_type(ChainType::Live)
    .with_genesis_config_preset_name(sp_genesis_builder::DEV_RUNTIME_PRESET)
    .with_genesis_config_patch(serde_json::json!({
        "sudo": { "key": null },
        "escrow": { "treasuryAccount": treasury },
        "governance": { "members": members },
        "balances": { "balances": balances },
        "aura": { "authorities": aura_authorities },
        "grandpa": { "authorities": grandpa_authorities }
    }))
    .with_properties(properties())
    .build())
}

/// Environment variable naming the optional genesis allocation file for the
/// public testnet preset. One entry per line: `<32-byte account hex> <amount>`,
/// where the amount is an unsigned integer in the chain's base unit. Blank lines
/// and `#` comments are ignored. Without the variable the allocation is empty.
pub const PUBLIC_TESTNET_ALLOCATION_ENV: &str = "OPENINFRA_PUBLIC_TESTNET_ALLOCATION_FILE";

/// Environment variable giving the cap on the total genesis allocation, in the
/// same unit as the allocation file. Required whenever an allocation file is
/// given, so the cap is an explicit decision and no amount is hard-coded.
pub const PUBLIC_TESTNET_ALLOCATION_CAP_ENV: &str = "OPENINFRA_PUBLIC_TESTNET_ALLOCATION_CAP";

/// Parses the genesis allocation file (see [`PUBLIC_TESTNET_ALLOCATION_ENV`]).
/// Rejects a malformed account, a non-numeric or zero amount, a repeated
/// account, and a total above `cap` (or one that overflows u64), so a bad file
/// cannot silently mint or double-count balances.
pub fn parse_public_testnet_allocation(
    contents: &str,
    cap: u64,
) -> Result<Vec<serde_json::Value>, String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut entries = Vec::new();
    let mut total: u64 = 0;
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = index + 1;
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [account_hex, amount] = fields.as_slice() else {
            return Err(format!(
                "allocation line {line_no}: expected an account and an amount, found {}",
                fields.len()
            ));
        };
        let account_bytes = decode_32_bytes(account_hex)
            .map_err(|error| format!("allocation line {line_no}: account {error}"))?;
        refuse_known_key(&account_bytes, &format!("allocation line {line_no}"))?;
        let amount: u64 = amount
            .parse()
            .map_err(|error| format!("allocation line {line_no}: amount: {error}"))?;
        if amount == 0 {
            return Err(format!(
                "allocation line {line_no}: amount must be positive"
            ));
        }
        if !seen.insert(account_bytes) {
            return Err(format!("allocation line {line_no}: account listed twice"));
        }
        total = total
            .checked_add(amount)
            .ok_or_else(|| format!("allocation line {line_no}: total overflows u64"))?;
        if total > cap {
            return Err(format!(
                "allocation line {line_no}: total {total} exceeds the cap {cap}"
            ));
        }
        let account = AccountId::from(account_bytes);
        entries.push(serde_json::json!([account, amount]));
    }
    Ok(entries)
}

/// Parses a governance members file (see
/// [`PUBLIC_TESTNET_GOVERNANCE_MEMBERS_ENV`]). Rejects a malformed or
/// repeated account.
pub fn parse_governance_members(contents: &str) -> Result<Vec<AccountId>, String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut members = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = index + 1;
        let bytes = decode_32_bytes(line)
            .map_err(|error| format!("governance members line {line_no}: account {error}"))?;
        refuse_known_key(&bytes, &format!("governance members line {line_no}"))?;
        if !seen.insert(bytes) {
            return Err(format!(
                "governance members line {line_no}: account listed twice"
            ));
        }
        members.push(AccountId::from(bytes));
    }
    Ok(members)
}

/// Parses the public testnet authority file (see
/// [`PUBLIC_TESTNET_AUTHORITIES_ENV`]). Rejects an empty set and any key that
/// is not exactly 32 bytes of hex, so a malformed file cannot produce a spec.
pub fn parse_public_testnet_authorities(
    contents: &str,
) -> Result<
    Vec<(
        sp_consensus_aura::sr25519::AuthorityId,
        sp_consensus_grandpa::AuthorityId,
    )>,
    String,
> {
    let mut authorities = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = index + 1;
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [aura_hex, grandpa_hex] = fields.as_slice() else {
            return Err(format!(
                "authorities line {line_no}: expected two keys (aura and grandpa), found {}",
                fields.len()
            ));
        };
        let aura_bytes = decode_32_bytes(aura_hex)
            .map_err(|error| format!("authorities line {line_no}: aura key {error}"))?;
        let grandpa_bytes = decode_32_bytes(grandpa_hex)
            .map_err(|error| format!("authorities line {line_no}: grandpa key {error}"))?;
        refuse_known_key(
            &aura_bytes,
            &format!("authorities line {line_no}: aura key"),
        )?;
        refuse_known_key(
            &grandpa_bytes,
            &format!("authorities line {line_no}: grandpa key"),
        )?;
        // The chain would take a repeated key and count its vote twice (ADR-085).
        if !seen.insert(aura_bytes) || !seen.insert(grandpa_bytes) {
            return Err(format!("authorities line {line_no}: a key is listed twice"));
        }
        authorities.push((
            sp_core::sr25519::Public::from_raw(aura_bytes).into(),
            sp_core::ed25519::Public::from_raw(grandpa_bytes).into(),
        ));
    }
    if authorities.is_empty() {
        return Err("public testnet authorities file lists no authority".to_string());
    }
    Ok(authorities)
}

/// Refuses a key that anyone can know: the all-zero key, and every public key of the development keyring in either
/// scheme. Each list of the public testnet genesis is checked with it (the authorities, the governance members, the
/// allocation and the treasury), since a genesis cannot be corrected once a network runs.
fn refuse_known_key(key: &[u8; 32], what: &str) -> Result<(), String> {
    if *key == [0u8; 32] {
        return Err(format!(
            "{what}: the all-zero key is nobody's and is refused"
        ));
    }
    if known_public_keys().contains(key) {
        return Err(format!(
            "{what}: a key of the development keyring is refused"
        ));
    }
    Ok(())
}

/// Every public key of the development keyring, in both schemes. Names are not checked, only keys.
fn known_public_keys() -> Vec<[u8; 32]> {
    sp_keyring::Sr25519Keyring::iter()
        .map(|keyring| keyring.public().0)
        .chain(sp_keyring::Ed25519Keyring::iter().map(|keyring| keyring.public().0))
        .collect()
}

fn decode_32_bytes(hex_key: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_key).map_err(|error| format!("is not hex: {error}"))?;
    bytes
        .try_into()
        .map_err(|_| "must contain 32 bytes".to_string())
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

    // ADR-049 §7 (issue #336): the account the Control Plane signs with. It is
    // not the sudo key, which only pauses the escrows. Unset: the sudo
    // account takes its place, for a chain that runs without a Control Plane.
    let bridge_account = match std::env::var("OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE") {
        Ok(path) => Some(
            account_from_public_key_file(&path)
                .map_err(|error| format!("development bridge public key: {error}"))?,
        ),
        Err(_) => None,
    };

    // Issue #312 (bridge-signer nonce contention): the dev funding
    // tooling (deployments/scripts/fund-dev-providers.sh and
    // bootstrap-network-validators.sh, both via `controlplane-admin
    // fund-account`) signs with its OWN genesis-endowed account instead
    // of the bridge key above, so funding transfers no longer race
    // the Control Plane's bridge-key submissions for one account's
    // nonce sequence. The funder's public key is read from
    // OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE when set -- the Compose dev
    // stack sets it (deployments/docker-compose.yml, mounted from the
    // funder-public.hex generate-dev-certs.sh generates next to the
    // bridge key); when it is unset no funder is endowed (the other spec consumers -- the CI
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

    let mut balance_endowments =
        operator_endowments(&sudo_account, bridge_account.as_ref()).map_err(str::to_string)?;
    // The fees go to the funder, or to the bridge without one: both exist at
    // genesis, and with no treasury nothing could be settled.
    let treasury_account = funder_account
        .clone()
        .or(bridge_account)
        .unwrap_or_else(|| sudo_account.clone());
    if let Some(funder_account) = funder_account {
        balance_endowments.push(serde_json::json!([funder_account, 1_000_000]));
    }

    // The dev stack's validator keys, admitted to governance from genesis
    // (ADR-049 Amendment 4). Unset: nobody is, and governance is inert.
    let members = match std::env::var(DEV_GOVERNANCE_MEMBERS_ENV) {
        Ok(path) => parse_governance_members(
            &std::fs::read_to_string(&path)
                .map_err(|error| format!("read development governance members: {error}"))?,
        )?,
        Err(_) => Vec::new(),
    };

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
        "escrow": { "treasuryAccount": treasury_account },
        "governance": { "members": members },
        "balances": { "balances": balance_endowments },
        "aura": { "authorities": aura_authorities },
        "grandpa": { "authorities": grandpa_authorities }
    }))
    .with_properties(properties())
    .build())
}

/// The dev genesis endowments besides the funder's: the 1,000,000-unit float the
/// funding scripts budget against for the bridge, and enough for the fees of
/// its calls for a sudo key of its own.
fn operator_endowments(
    sudo: &AccountId,
    bridge: Option<&AccountId>,
) -> Result<Vec<serde_json::Value>, &'static str> {
    match bridge {
        Some(bridge) if bridge == sudo => {
            Err("the development bridge key must not be the sudo key (ADR-049 §7)")
        }
        Some(bridge) => Ok(vec![
            serde_json::json!([bridge, 1_000_000]),
            serde_json::json!([sudo, 10_000]),
        ]),
        None => Ok(vec![serde_json::json!([sudo, 1_000_000])]),
    }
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
    use super::{
        account_from_public_key_file, operator_endowments, parse_governance_members,
        parse_public_testnet_allocation, parse_public_testnet_authorities,
        public_testnet_chain_spec_from, refuse_test_clocks, AccountId,
    };
    use polkadot_sdk::sp_keyring;

    #[test]
    fn a_public_testnet_spec_takes_no_test_clock() {
        assert!(refuse_test_clocks(true).is_err());
        assert!(refuse_test_clocks(false).is_ok());
    }

    /// A key of the development keyring, or the all-zero key, in each of the four lists of the public testnet
    /// genesis, in every position: refused. A key nobody knows passes.
    #[test]
    fn a_public_testnet_list_refuses_a_known_key_in_every_position() {
        let alice_sr = hex::encode(sp_keyring::Sr25519Keyring::Alice.public().0);
        let alice_ed = hex::encode(sp_keyring::Ed25519Keyring::Alice.public().0);
        let zero = hex::encode([0u8; 32]);
        let good = hex::encode([9u8; 32]);
        for bad in [&alice_sr, &alice_ed, &zero] {
            assert!(
                parse_public_testnet_authorities(&format!("{good} {bad}\n")).is_err(),
                "a known key as the grandpa key: {bad}"
            );
            assert!(
                parse_public_testnet_authorities(&format!("{bad} {good}\n")).is_err(),
                "a known key as the aura key: {bad}"
            );
            assert!(
                parse_governance_members(&format!("{bad}\n")).is_err(),
                "a known key as a governance member: {bad}"
            );
            assert!(
                parse_public_testnet_allocation(&format!("{bad} 5\n"), 100).is_err(),
                "a known key in the allocation: {bad}"
            );
        }
        assert!(
            parse_public_testnet_authorities(&format!("{good} {}\n", hex::encode([8u8; 32])))
                .is_ok()
        );
        assert!(parse_governance_members(&format!("{good}\n")).is_ok());
        assert!(parse_public_testnet_allocation(&format!("{good} 5\n"), 100).is_ok());
    }

    #[test]
    fn a_public_testnet_treasury_refuses_a_known_key() {
        let alice_sr = hex::encode(sp_keyring::Sr25519Keyring::Alice.public().0);
        let alice_ed = hex::encode(sp_keyring::Ed25519Keyring::Alice.public().0);
        let zero = hex::encode([0u8; 32]);
        for bad in [&alice_sr, &alice_ed, &zero] {
            let refused = public_testnet_chain_spec_from(
                &format!("{} {}\n", hex::encode([9u8; 32]), hex::encode([8u8; 32])),
                &three_members(),
                "",
                0,
                Some(bad),
            );
            // ChainSpec has no Debug, so the refusal is matched rather than unwrapped with expect_err.
            let message = match refused {
                Ok(_) => panic!("a known treasury key must be refused: {bad}"),
                Err(message) => message,
            };
            assert!(
                message.contains("refused"),
                "not the key refusal: {message}"
            );
        }
    }

    fn three_members() -> String {
        [1u8, 2, 3].map(|n| hex::encode([n; 32])).join("\n")
    }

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
    fn the_bridge_is_endowed_apart_from_the_sudo_key_and_never_is_it() {
        let (sudo, bridge) = (AccountId::from([1; 32]), AccountId::from([2; 32]));
        assert_eq!(
            operator_endowments(&sudo, Some(&bridge)).unwrap(),
            [
                serde_json::json!([bridge, 1_000_000]),
                serde_json::json!([sudo, 10_000])
            ]
        );
        assert_eq!(
            operator_endowments(&sudo, None).unwrap(),
            [serde_json::json!([sudo, 1_000_000])]
        );
        assert!(operator_endowments(&sudo, Some(&sudo)).is_err());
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

    #[test]
    fn public_testnet_authorities_parse_one_aura_and_grandpa_key_per_line() {
        let contents = format!("# comment\n\n{} {}\n", "ab".repeat(32), "cd".repeat(32));
        let authorities =
            parse_public_testnet_authorities(&contents).expect("a valid authority line parses");
        assert_eq!(authorities.len(), 1);
    }

    #[test]
    fn public_testnet_authorities_reject_an_empty_set() {
        assert!(parse_public_testnet_authorities("# only comments\n\n").is_err());
    }

    #[test]
    fn public_testnet_authorities_reject_a_missing_grandpa_key() {
        assert!(parse_public_testnet_authorities(&"ab".repeat(32)).is_err());
    }

    #[test]
    fn public_testnet_authorities_reject_a_short_key() {
        let line = format!("{} {}", "ab".repeat(31), "cd".repeat(32));
        assert!(parse_public_testnet_authorities(&line).is_err());
    }

    #[test]
    fn public_testnet_spec_has_no_sudo_key_no_implicit_endowment_and_no_boot_nodes() {
        let line = format!("{} {}\n", "ab".repeat(32), "cd".repeat(32));
        let treasury = "ef".repeat(32);
        let spec = public_testnet_chain_spec_from(
            &line,
            &three_members(),
            &format!("{treasury} 1\n"),
            1,
            Some(&treasury),
        )
        .expect("one valid authority builds a spec");
        let json: serde_json::Value =
            serde_json::from_str(&spec.as_json(false).expect("the spec serializes to JSON"))
                .expect("the spec JSON parses");
        assert_eq!(json["id"], "openinfra-testnet");
        assert_eq!(json["chainType"], "Live");
        assert!(json["bootNodes"]
            .as_array()
            .expect("bootNodes is an array")
            .is_empty());
        let patch = &json["genesis"]["runtimeGenesis"]["patch"];
        assert!(
            patch["sudo"]["key"].is_null(),
            "no sudo key on the public testnet"
        );
        let balances = patch["balances"]["balances"]
            .as_array()
            .expect("balances is an array");
        assert_eq!(balances.len(), 1, "only what the allocation lists");
        // The fee recipient is the one given, not the dev preset's.
        assert_eq!(patch["escrow"]["treasuryAccount"], balances[0][0]);
    }

    #[test]
    fn public_testnet_spec_refuses_a_missing_or_unfunded_treasury() {
        let line = format!("{} {}\n", "ab".repeat(32), "cd".repeat(32));
        let allocation = format!("{} 1\n", "ef".repeat(32));
        let refused = |treasury: Option<&str>| {
            public_testnet_chain_spec_from(&line, &three_members(), &allocation, 1, treasury)
                .err()
                .expect("the spec is refused")
        };
        assert!(refused(None).contains("is required"));
        assert!(refused(Some("ab")).contains("32 bytes"));
        assert!(refused(Some(&"12".repeat(32))).contains("genesis allocation"));
    }

    #[test]
    fn public_testnet_allocation_parses_accounts_and_amounts() {
        let contents = format!("# reserve\n{} 1000000\n", "ab".repeat(32));
        let entries = parse_public_testnet_allocation(&contents, 1_000_000)
            .expect("a valid allocation line parses");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0][1], 1_000_000);
    }

    #[test]
    fn public_testnet_allocation_rejects_zero_duplicate_and_malformed_lines() {
        let account = "ab".repeat(32);
        assert!(parse_public_testnet_allocation(&format!("{account} 0\n"), 10).is_err());
        assert!(parse_public_testnet_allocation(&format!("{account} x\n"), 10).is_err());
        assert!(parse_public_testnet_allocation(&format!("{account}\n"), 10).is_err());
        assert!(
            parse_public_testnet_allocation(&format!("{account} 1\n{account} 2\n"), 10).is_err()
        );

        // A total above the cap, and one that overflows u64, are both rejected.
        let other = "cd".repeat(32);
        assert!(parse_public_testnet_allocation(&format!("{account} 6\n{other} 6\n"), 10).is_err());
        assert!(parse_public_testnet_allocation(
            &format!("{account} {}\n{other} 1\n", u64::MAX),
            u64::MAX
        )
        .is_err());
    }

    #[test]
    fn public_testnet_spec_carries_the_allocation_it_is_given() {
        let authority = format!("{} {}\n", "ab".repeat(32), "cd".repeat(32));
        let allocation = format!("{} 1000000\n", "ef".repeat(32));
        let spec = public_testnet_chain_spec_from(
            &authority,
            &three_members(),
            &allocation,
            1_000_000,
            Some(&"ef".repeat(32)),
        )
        .expect("a spec with an allocation builds");
        let json: serde_json::Value =
            serde_json::from_str(&spec.as_json(false).expect("the spec serializes"))
                .expect("the spec JSON parses");
        let balances = json["genesis"]["runtimeGenesis"]["patch"]["balances"]["balances"]
            .as_array()
            .expect("balances is an array");
        assert_eq!(balances.len(), 1);
        assert_eq!(balances[0][1], 1_000_000);
    }

    #[test]
    fn public_testnet_needs_enough_distinct_governance_members() {
        let line = format!("{} {}", hex::encode([1u8; 32]), hex::encode([2u8; 32]));
        let two = [1u8, 2].map(|n| hex::encode([n; 32])).join("\n");
        let treasury = "ef".repeat(32);
        let allocation = format!("{treasury} 1\n");
        assert!(
            public_testnet_chain_spec_from(&line, &two, &allocation, 1, Some(&treasury)).is_err()
        );
        assert!(parse_governance_members(&format!("{two}\n{two}")).is_err());
        assert!(parse_governance_members("not-hex").is_err());

        // The list reaches the runtime's genesis: building the state fails on
        // an unknown field or a refused member.
        let spec = public_testnet_chain_spec_from(
            &line,
            &three_members(),
            &allocation,
            1,
            Some(&treasury),
        )
        .expect("three members build a spec");
        polkadot_sdk::sp_runtime::BuildStorage::build_storage(&spec)
            .expect("the genesis state builds with its members");
    }
}
