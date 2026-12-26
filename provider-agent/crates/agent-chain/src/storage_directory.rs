//! The reading side of the storage directory: which storage nodes are live, and what the
//! mailboxes say about them, merged into one listing. It is the Rust counterpart of the Go
//! directory's listing (ADR-068 Amendment 3).
//!
//! A node is live when the finalized provider registry holds it, not suspended or removed. Its
//! key is the one the registry holds at the finalized head, read through `storage_node_key`:
//! after a key rotation that is the new key. A mailbox record is accepted only when it verifies
//! under its own key and that key is the node's current key. A record signed by the key before a
//! rotation is therefore left aside and counted, even though its own signature is valid.
//!
//! A mailbox is believed about nothing else: a page that fails fails that mailbox only, a list
//! that goes backwards or never ends is cut and reported, and what the mailboxes disagree about
//! is reported as a problem, never hidden. This module dials nothing; the page source is the
//! caller's.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;

use agent_core::storage_record::StorageRecord;
use async_trait::async_trait;

use crate::bond::providers_storage_key;
use crate::storage_node_key::{check_node_address_with, storage_node_key, NodeKeyError};
use crate::verifier::ChainVerifier;

/// Records per mailbox page the directory asks for.
pub const PAGE_SIZE: usize = 256;
/// Pages one mailbox listing reads at most: a mailbox holds at most 4096 records.
pub const MAX_PAGES: usize = 32;
/// Bytes one mailbox page may carry: 256 records of 1024 bytes, in hex.
pub const MAX_PAGE_BYTES: usize = 1 << 20;
/// The time one mailbox's whole listing may take (ND1). A mailbox that is slower is reported
/// as not answering, and the others still count.
pub const MAILBOX_TIME_LIMIT: Duration = Duration::from_secs(10);
/// Provider keys read per chain page, and pages read at most.
const PROVIDER_PAGE_COUNT: u32 = 256;
const PROVIDER_MAX_PAGES: usize = 64;
/// A provider storage key is the map's prefix, a 16-byte hash and the 32-byte account.
const PROVIDER_KEY_LEN: usize = 32 + 16 + 32;

/// One page of a mailbox's list, as the mailbox answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Records in hex, as the mailbox holds them.
    pub records: Vec<String>,
    /// The cursor of the next page; empty when there is none.
    pub next: String,
    /// Whether the mailbox says its list is complete.
    pub complete: bool,
}

/// Reads the pages of one mailbox. `after` is the cursor of the page wanted (none for the
/// first). A failed page fails that mailbox's whole listing.
#[async_trait]
pub trait PageSource: Send + Sync {
    async fn page(&self, after: Option<&str>) -> Result<Page, String>;
}

/// A record the caller's verifier accepted: its account, the key the account holds now (the
/// key the record was signed by), its time and its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub account: [u8; 32],
    pub key: [u8; 32],
    pub signed_at: u64,
    pub address: String,
}

/// What one mailbox holds: the newest valid record of each account, and what is wrong with its
/// answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MailboxListing {
    pub held: BTreeMap<[u8; 32], Verified>,
    pub problems: Vec<String>,
}

/// A storage node the finalized registry holds as live, with the key it must present now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveNode {
    pub account: [u8; 32],
    pub key: [u8; 32],
}

/// The live nodes, and what was wrong reading the registry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveNodes {
    pub nodes: Vec<LiveNode>,
    pub problems: Vec<String>,
}

/// The merged listing of every mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// The newest valid record of each account, in account order.
    pub records: Vec<([u8; 32], Verified)>,
    /// Why the records may not be all of them, or not the latest. Empty means every mailbox
    /// answered completely, with the same accounts and addresses.
    pub problems: Vec<String>,
}

/// The live storage nodes at the finalized head. A node whose record is suspended, removed or
/// not a provider at all is left out. The account is taken from each registry key, and the key
/// from the registry record at the same head.
pub async fn live_nodes(verifier: &dyn ChainVerifier) -> Result<LiveNodes, String> {
    live_nodes_bounded(verifier, PROVIDER_PAGE_COUNT, PROVIDER_MAX_PAGES).await
}

/// `live_nodes` with its page size and page count given. When the registry does not end within
/// the page count, the nodes read so far are returned and the listing says so (ND4).
async fn live_nodes_bounded(
    verifier: &dyn ChainVerifier,
    page_count: u32,
    max_pages: usize,
) -> Result<LiveNodes, String> {
    let prefix = &providers_storage_key(&[0u8; 32])[..32];
    let mut accounts = BTreeSet::new();
    let mut odd_keys = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    let mut finished = false;
    for _ in 0..max_pages {
        let page = verifier
            .read_storage_keys_paged(prefix, page_count, cursor.as_deref())
            .await
            .map_err(|error| format!("the provider list could not be read: {error}"))?;
        let full = page.len() >= page_count as usize;
        let Some(last) = page.last().cloned() else {
            finished = true;
            break;
        };
        for key in page {
            // Sources differ on whether the start key is included.
            if cursor.as_ref().is_some_and(|before| key <= *before) {
                continue;
            }
            match account_of_provider_key(&key) {
                Some(account) => {
                    accounts.insert(account);
                }
                None => odd_keys += 1,
            }
        }
        cursor = Some(last);
        if !full {
            finished = true;
            break;
        }
    }
    let mut out = LiveNodes::default();
    if !finished {
        out.problems.push(format!(
            "the provider list was cut short after {max_pages} pages; some live nodes may be missing"
        ));
    }
    if odd_keys > 0 {
        out.problems.push(format!(
            "{odd_keys} provider key(s) of another shape were skipped"
        ));
    }
    for account in accounts {
        match storage_node_key(verifier, &account).await {
            Ok(key) => out.nodes.push(LiveNode { account, key }),
            Err(NodeKeyError::NotRegistered | NodeKeyError::Inactive) => {}
            Err(NodeKeyError::Record) => out
                .problems
                .push("a provider record has the wrong size and is not used".to_owned()),
            Err(NodeKeyError::Chain) => {
                return Err("a provider record could not be read at the finalized head".to_owned())
            }
        }
    }
    Ok(out)
}

/// The account of a provider storage key, when the key is exactly the key of that account.
fn account_of_provider_key(key: &[u8]) -> Option<[u8; 32]> {
    if key.len() != PROVIDER_KEY_LEN {
        return None;
    }
    let account: [u8; 32] = key[PROVIDER_KEY_LEN - 32..].try_into().ok()?;
    (providers_storage_key(&account) == key).then_some(account)
}

/// Reads every page of one mailbox. `verify` checks one record given as bytes.
pub async fn read_mailbox(
    name: &str,
    source: &dyn PageSource,
    verify: impl Fn(&[u8]) -> Option<Verified>,
) -> Result<MailboxListing, String> {
    let mut out = MailboxListing::default();
    let mut incomplete = false;
    let mut invalid = 0usize;
    let mut after: Option<String> = None;
    for read in 0..=MAX_PAGES {
        if read == MAX_PAGES {
            out.problems.push(format!(
                "{name}: the list does not end; only its first part was read"
            ));
            break;
        }
        let answer = source.page(after.as_deref()).await?;
        // ND2: a page larger than the directory reads fails this mailbox, before any record is checked.
        let bytes: usize = answer.records.iter().map(String::len).sum();
        if answer.records.len() > PAGE_SIZE || bytes > MAX_PAGE_BYTES {
            return Err(format!("{name}: a page is larger than the directory reads"));
        }
        incomplete |= !answer.complete;
        for text in &answer.records {
            match hex_decode(text).and_then(|wire| verify(&wire)) {
                None => invalid += 1,
                Some(record) => match out.held.get(&record.account) {
                    Some(before) if before.signed_at >= record.signed_at => {}
                    _ => {
                        out.held.insert(record.account, record);
                    }
                },
            }
        }
        if answer.next.is_empty() {
            break;
        }
        if after
            .as_deref()
            .is_some_and(|prev| answer.next.as_str() <= prev)
        {
            out.problems.push(format!(
                "{name}: the list goes backwards; only its first part was read"
            ));
            break;
        }
        after = Some(answer.next);
    }
    if incomplete {
        out.problems
            .push(format!("{name}: says its list is not complete yet"));
    }
    if invalid > 0 {
        out.problems.push(format!(
            "{name}: {invalid} record(s) did not check out and were left aside"
        ));
    }
    Ok(out)
}

/// Accepts a record only if it verifies under its own key and that key is the node's key at the
/// finalized head.
fn verify_current(
    wire: &[u8],
    chain_genesis: [u8; 32],
    now: u64,
    current: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Option<Verified> {
    let record = StorageRecord::verify(wire, chain_genesis, now).ok()?;
    let key = *current.get(&record.provider_account)?;
    if record.provider_public_key != key {
        return None;
    }
    Some(Verified {
        account: record.provider_account,
        key,
        signed_at: record.signed_at,
        address: record.address,
    })
}

/// Merges the mailboxes' answers. A mailbox that failed is a problem, not a veto; the listing
/// fails only when no mailbox answered.
pub fn merge(answers: Vec<(String, Result<MailboxListing, String>)>) -> Result<Listing, String> {
    let mut listing = Listing::default();
    let mut newest: BTreeMap<[u8; 32], Verified> = BTreeMap::new();
    let mut answered: Vec<(String, MailboxListing)> = Vec::new();
    for (name, answer) in answers {
        match answer {
            Err(error) => listing
                .problems
                .push(format!("{name}: did not answer: {error}")),
            Ok(held) => {
                listing.problems.extend(held.problems.iter().cloned());
                for (account, record) in &held.held {
                    match newest.get(account) {
                        Some(before) if before.signed_at >= record.signed_at => {}
                        _ => {
                            newest.insert(*account, record.clone());
                        }
                    }
                }
                answered.push((name, held));
            }
        }
    }
    if answered.is_empty() {
        return Err(format!("no mailbox answered: {:?}", listing.problems));
    }
    for (name, held) in &answered {
        let mut missing = 0usize;
        let mut differs = 0usize;
        for (account, record) in &newest {
            match held.held.get(account) {
                None => missing += 1,
                Some(theirs) if theirs.address != record.address => differs += 1,
                Some(_) => {}
            }
        }
        if missing > 0 {
            listing.problems.push(format!(
                "{name}: lacks {missing} of the {} records the mailboxes hold together",
                newest.len()
            ));
        }
        if differs > 0 {
            listing.problems.push(format!(
                "{name}: gives an older address for {differs} provider(s); the newest is used"
            ));
        }
    }
    listing.records = newest.into_iter().collect();
    Ok(listing)
}

/// The live nodes' records, merged across the mailboxes. Each record is accepted only under the
/// node's key at the finalized head, and the listing carries that key. Each mailbox has
/// `MAILBOX_TIME_LIMIT` to answer (ND1).
pub async fn list(
    verifier: &dyn ChainVerifier,
    mailboxes: &[(String, &dyn PageSource)],
    chain_genesis: [u8; 32],
    now: u64,
) -> Result<Listing, String> {
    list_within(verifier, mailboxes, chain_genesis, now, MAILBOX_TIME_LIMIT).await
}

/// `list` with the time each mailbox has to answer given.
pub async fn list_within(
    verifier: &dyn ChainVerifier,
    mailboxes: &[(String, &dyn PageSource)],
    chain_genesis: [u8; 32],
    now: u64,
    limit: Duration,
) -> Result<Listing, String> {
    let live = live_nodes(verifier).await?;
    let current: BTreeMap<[u8; 32], [u8; 32]> = live
        .nodes
        .iter()
        .map(|node| (node.account, node.key))
        .collect();
    let mut answers = Vec::with_capacity(mailboxes.len());
    for (name, source) in mailboxes {
        let verify = |wire: &[u8]| verify_current(wire, chain_genesis, now, &current);
        let answer = match tokio::time::timeout(limit, read_mailbox(name, *source, verify)).await {
            Ok(answer) => answer,
            Err(_) => Err(format!("the mailbox did not answer within {limit:?}")),
        };
        answers.push((name.clone(), answer));
    }
    let mut listing = merge(answers)?;
    let mut problems = live.problems;
    problems.append(&mut listing.problems);
    listing.problems = problems;
    Ok(listing)
}

/// One address to dial for one account, pinned to that account's key. An address that two
/// accounts share is dialled once for each, each time with its own account's key (ND3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialTarget {
    pub account: [u8; 32],
    pub key: [u8; 32],
    pub address: SocketAddr,
}

/// The dial targets of a listing, each address checked as a public IP and port (ND3). An
/// address that is refused is left out and reported.
pub fn dial_targets(listing: &Listing) -> (Vec<DialTarget>, Vec<String>) {
    dial_targets_with(listing, false)
}

/// [`dial_targets`], with the dev switch `allow_non_public_locators_dev` (the one the delivery locators and
/// the image layers use). Off, only public addresses are dialled.
pub fn dial_targets_with(
    listing: &Listing,
    allow_non_public: bool,
) -> (Vec<DialTarget>, Vec<String>) {
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    let mut problems = Vec::new();
    for (account, record) in &listing.records {
        match check_node_address_with(&record.address, allow_non_public) {
            Ok(address) => {
                if seen.insert((*account, address)) {
                    targets.push(DialTarget {
                        account: *account,
                        key: record.key,
                        address,
                    });
                }
            }
            Err(reason) => problems.push(format!("a provider's address is refused: {reason}")),
        }
    }
    (targets, problems)
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some((hi * 16 + lo) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::{ChainError, FinalizedHead, LagStatus, RuntimeVersionInfo};
    use ed25519_dalek::SigningKey;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    const GENESIS: [u8; 32] = [42; 32];
    const NOW: u64 = 1_700_000_000;

    /// A finalized registry: storage key to value.
    struct Chain {
        storage: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    }

    impl Chain {
        fn new() -> Self {
            Chain {
                storage: Mutex::new(BTreeMap::new()),
            }
        }

        /// Registers `account` with `key` and a status byte (0 active, 3 suspended, 4 removed).
        fn register(&self, account: [u8; 32], key: [u8; 32], status: u8) {
            let mut value = vec![0u8; 32];
            value.extend_from_slice(&key);
            value.push(status);
            self.storage
                .lock()
                .unwrap()
                .insert(providers_storage_key(&account), value);
        }
    }

    #[async_trait::async_trait]
    impl ChainVerifier for Chain {
        fn source_name(&self) -> &'static str {
            "mock"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            Ok(FinalizedHead {
                hash: [7u8; 32],
                number: 100,
            })
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            Ok(RuntimeVersionInfo {
                spec_version: 1,
                transaction_version: 1,
            })
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            Ok(LagStatus {
                finalized: FinalizedHead {
                    hash: [7u8; 32],
                    number: 100,
                },
                announced: None,
                finalized_head_stale: None,
            })
        }
        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(self.storage.lock().unwrap().get(key).cloned())
        }
        async fn read_storage_keys_paged(
            &self,
            prefix: &[u8],
            count: u32,
            start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            let storage = self.storage.lock().unwrap();
            Ok(storage
                .keys()
                .filter(|key| key.starts_with(prefix))
                .filter(|key| start_key.is_none_or(|start| key.as_slice() > start))
                .take(count as usize)
                .cloned()
                .collect())
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok(GENESIS)
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(0)
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            Ok(())
        }
        fn expected_runtime_version(&self) -> crate::verifier::ExpectedRuntimeVersion {
            crate::verifier::ExpectedRuntimeVersion {
                spec_version: 1,
                transaction_version: 1,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
    }

    /// Serves the given pages in order.
    struct Scripted(Mutex<VecDeque<Page>>);

    #[async_trait::async_trait]
    impl PageSource for Scripted {
        async fn page(&self, _after: Option<&str>) -> Result<Page, String> {
            self.0
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| "no more pages".to_owned())
        }
    }

    fn scripted(pages: Vec<Page>) -> Scripted {
        Scripted(Mutex::new(pages.into()))
    }

    fn page(records: Vec<String>, next: &str, complete: bool) -> Page {
        Page {
            records,
            next: next.to_owned(),
            complete,
        }
    }

    fn signer(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// A real signed record of `account`, made by `key`, as hex.
    fn signed_hex(key: &SigningKey, account: [u8; 32], signed_at: u64, address: &str) -> String {
        let wire = StorageRecord {
            chain_genesis: GENESIS,
            provider_account: account,
            provider_public_key: key.verifying_key().to_bytes(),
            signed_at,
            address: address.to_owned(),
        }
        .sign(key)
        .unwrap();
        wire.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A fake record for the merge tests: "<account>|<time>|<address>", verified by its text.
    fn fake_hex(account: u8, signed_at: u64, address: &str) -> String {
        format!("{account}|{signed_at}|{address}")
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn verify_fake(wire: &[u8]) -> Option<Verified> {
        let text = std::str::from_utf8(wire).ok()?;
        let mut parts = text.splitn(3, '|');
        let account: u8 = parts.next()?.parse().ok()?;
        let signed_at: u64 = parts.next()?.parse().ok()?;
        let address = parts.next()?.to_owned();
        Some(Verified {
            account: [account; 32],
            key: [account; 32],
            signed_at,
            address,
        })
    }

    #[test]
    fn the_provider_key_of_an_account_is_recognised_and_only_that_one() {
        let prefix = &providers_storage_key(&[0u8; 32])[..32];
        let key = providers_storage_key(&[3u8; 32]);
        assert!(key.starts_with(prefix));
        assert_eq!(account_of_provider_key(&key), Some([3u8; 32]));
        assert_eq!(account_of_provider_key(&key[..40]), None);
    }

    #[tokio::test]
    async fn the_newest_valid_record_of_each_account_is_kept() {
        let source = scripted(vec![page(
            vec![
                fake_hex(1, 10, "10.1.1.1:9000"),
                fake_hex(1, 30, "10.1.1.2:9000"),
                fake_hex(1, 20, "10.1.1.3:9000"),
            ],
            "",
            true,
        )]);
        let held = read_mailbox("a", &source, verify_fake).await.unwrap();
        assert_eq!(held.held[&[1u8; 32]].address, "10.1.1.2:9000");
        assert!(held.problems.is_empty());
    }

    #[tokio::test]
    async fn a_record_that_does_not_check_out_is_left_aside_and_reported() {
        let source = scripted(vec![page(
            vec![
                fake_hex(1, 10, "10.1.1.1:9000"),
                "zz".to_owned(),
                "0a0b".to_owned(),
            ],
            "",
            true,
        )]);
        let held = read_mailbox("a", &source, verify_fake).await.unwrap();
        assert_eq!(held.held.len(), 1);
        assert!(held
            .problems
            .iter()
            .any(|p| p.contains("2 record(s) did not check out")));
    }

    #[tokio::test]
    async fn a_list_that_goes_backwards_stops_and_says_so() {
        let source = scripted(vec![
            page(vec![fake_hex(1, 10, "10.1.1.1:9000")], "k2", false),
            page(vec![fake_hex(2, 10, "10.1.1.2:9000")], "k1", false),
        ]);
        let held = read_mailbox("a", &source, verify_fake).await.unwrap();
        assert_eq!(held.held.len(), 2, "the second page's records are kept");
        assert!(held.problems.iter().any(|p| p.contains("goes backwards")));
    }

    #[tokio::test]
    async fn a_list_that_never_ends_is_cut_at_the_page_bound() {
        let pages: Vec<Page> = (1..=MAX_PAGES + 8)
            .map(|i| page(Vec::new(), &format!("k{i:04}"), true))
            .collect();
        let source = scripted(pages);
        let held = read_mailbox("a", &source, verify_fake).await.unwrap();
        assert!(held.problems.iter().any(|p| p.contains("does not end")));
        assert_eq!(
            source.0.lock().unwrap().len(),
            8,
            "exactly MAX_PAGES pages were read"
        );
    }

    #[tokio::test]
    async fn a_failed_mailbox_fails_only_itself() {
        let chain = Chain::new();
        let good = scripted(vec![page(vec![fake_hex(3, 5, "10.3.3.3:9000")], "", true)]);
        let failing = Scripted(Mutex::new(VecDeque::new()));
        let mailboxes: Vec<(String, &dyn PageSource)> = vec![
            ("a".to_owned(), &failing as &dyn PageSource),
            ("b".to_owned(), &good as &dyn PageSource),
        ];
        let listing = list(&chain, &mailboxes, GENESIS, NOW).await;
        // No live node, so no record can be accepted: the listing is empty, not an error.
        let listing = listing.unwrap();
        assert!(listing.records.is_empty());
        assert!(listing
            .problems
            .iter()
            .any(|p| p.starts_with("a: did not answer")));
    }

    #[test]
    fn no_answering_mailbox_is_an_error() {
        let answers = vec![("a".to_owned(), Err("down".to_owned()))];
        assert!(merge(answers).is_err());
    }

    #[test]
    fn a_mailbox_that_lacks_or_differs_is_reported_and_the_newest_is_used() {
        let a = MailboxListing {
            held: BTreeMap::from([
                ([1u8; 32], verify_fake(b"1|50|10.1.1.9:9000").unwrap()),
                ([2u8; 32], verify_fake(b"2|5|10.2.2.2:9000").unwrap()),
            ]),
            problems: Vec::new(),
        };
        let b = MailboxListing {
            held: BTreeMap::from([([1u8; 32], verify_fake(b"1|10|10.1.1.1:9000").unwrap())]),
            problems: Vec::new(),
        };
        let listing = merge(vec![("a".to_owned(), Ok(a)), ("b".to_owned(), Ok(b))]).unwrap();
        assert_eq!(listing.records.len(), 2);
        assert_eq!(
            listing.records[0].1.address, "10.1.1.9:9000",
            "the newest is used"
        );
        assert!(listing
            .problems
            .iter()
            .any(|p| p == "b: lacks 1 of the 2 records the mailboxes hold together"));
        assert!(listing
            .problems
            .iter()
            .any(|p| p == "b: gives an older address for 1 provider(s); the newest is used"));
    }

    #[test]
    fn a_shared_address_is_dialled_once_per_account_with_that_accounts_key() {
        let listing = Listing {
            records: vec![
                (
                    [1u8; 32],
                    Verified {
                        account: [1u8; 32],
                        key: [11u8; 32],
                        signed_at: 1,
                        address: "93.184.216.34:7000".to_owned(),
                    },
                ),
                (
                    [2u8; 32],
                    Verified {
                        account: [2u8; 32],
                        key: [22u8; 32],
                        signed_at: 1,
                        address: "93.184.216.34:7000".to_owned(),
                    },
                ),
                (
                    [3u8; 32],
                    Verified {
                        account: [3u8; 32],
                        key: [33u8; 32],
                        signed_at: 1,
                        address: "127.0.0.1:7000".to_owned(),
                    },
                ),
            ],
            problems: Vec::new(),
        };
        let (targets, problems) = dial_targets(&listing);
        assert_eq!(
            targets.len(),
            2,
            "one target per account, each with its own key"
        );
        assert_eq!(targets[0].key, [11u8; 32]);
        assert_eq!(targets[1].key, [22u8; 32]);
        assert_eq!(
            problems.len(),
            1,
            "the loopback address is refused and reported"
        );
        let (targets, problems) = dial_targets_with(&listing, true);
        assert_eq!(
            (targets.len(), problems.len()),
            (3, 0),
            "with the dev switch the loopback node is dialled too"
        );
    }

    #[test]
    fn a_page_over_the_record_or_byte_bound_fails_the_mailbox() {
        let many = Scripted(Mutex::new(VecDeque::from([page(
            vec!["00".to_owned(); PAGE_SIZE + 1],
            "",
            true,
        )])));
        let huge = Scripted(Mutex::new(VecDeque::from([page(
            vec!["0".repeat(MAX_PAGE_BYTES + 2)],
            "",
            true,
        )])));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(rt.block_on(read_mailbox("a", &many, verify_fake)).is_err());
        assert!(rt.block_on(read_mailbox("b", &huge, verify_fake)).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_mailbox_that_never_answers_is_timed_out_and_the_others_still_count() {
        struct Pending;
        #[async_trait::async_trait]
        impl PageSource for Pending {
            async fn page(&self, _after: Option<&str>) -> Result<Page, String> {
                std::future::pending().await
            }
        }
        let chain = Chain::new();
        let account = [1u8; 32];
        let key = signer(2);
        chain.register(account, key.verifying_key().to_bytes(), 0);
        let good = scripted(vec![page(
            vec![signed_hex(&key, account, NOW - 30, "93.184.216.41:7000")],
            "",
            true,
        )]);
        let slow = Pending;
        let mailboxes: Vec<(String, &dyn PageSource)> = vec![
            ("slow".to_owned(), &slow as &dyn PageSource),
            ("good".to_owned(), &good as &dyn PageSource),
        ];
        let listing = list_within(&chain, &mailboxes, GENESIS, NOW, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            listing.records.len(),
            1,
            "the answering mailbox still counts"
        );
        assert!(listing
            .problems
            .iter()
            .any(|p| p.starts_with("slow: did not answer: the mailbox did not answer within")));
    }

    #[tokio::test]
    async fn a_registry_cut_short_is_reported() {
        let chain = Chain::new();
        for seed in 1..=3u8 {
            chain.register([seed; 32], signer(seed + 10).verifying_key().to_bytes(), 0);
        }
        let live = live_nodes_bounded(&chain, 2, 1).await.unwrap();
        assert_eq!(live.nodes.len(), 2, "the nodes of the first page are read");
        assert!(live
            .problems
            .iter()
            .any(|p| p.contains("cut short after 1 pages")));
        let whole = live_nodes_bounded(&chain, 2, 4).await.unwrap();
        assert_eq!(whole.nodes.len(), 3);
        assert!(
            whole.problems.is_empty(),
            "a registry read to its end is not reported"
        );
    }

    #[tokio::test]
    async fn a_rotated_node_is_listed_under_its_current_key_only() {
        let chain = Chain::new();
        let account = [1u8; 32];
        let old = signer(9);
        let new = signer(2);
        chain.register(account, new.verifying_key().to_bytes(), 0);
        // A suspended node and a removed node are not live, whatever their mailbox says.
        chain.register([5u8; 32], signer(5).verifying_key().to_bytes(), 3);
        chain.register([6u8; 32], signer(6).verifying_key().to_bytes(), 4);

        let live = live_nodes(&chain).await.unwrap();
        assert_eq!(
            live.nodes,
            vec![LiveNode {
                account,
                key: new.verifying_key().to_bytes(),
            }]
        );

        // The mailbox holds the record of the old key, which is newer, and of the new key.
        let source = scripted(vec![page(
            vec![
                signed_hex(&old, account, NOW - 30, "93.184.216.40:7000"),
                signed_hex(&new, account, NOW - 60, "93.184.216.41:7000"),
            ],
            "",
            true,
        )]);
        let mailboxes: Vec<(String, &dyn PageSource)> =
            vec![("m1".to_owned(), &source as &dyn PageSource)];
        let listing = list(&chain, &mailboxes, GENESIS, NOW).await.unwrap();

        assert_eq!(listing.records.len(), 1);
        let (listed, record) = &listing.records[0];
        assert_eq!(*listed, account);
        assert_eq!(record.key, new.verifying_key().to_bytes());
        assert_eq!(
            record.address, "93.184.216.41:7000",
            "the old key's record is not taken"
        );
        assert!(listing
            .problems
            .iter()
            .any(|p| p == "m1: 1 record(s) did not check out and were left aside"));
    }

    #[tokio::test]
    async fn a_mailbox_holding_only_the_old_key_lists_nothing_for_the_node() {
        let chain = Chain::new();
        let account = [1u8; 32];
        let old = signer(9);
        chain.register(account, signer(2).verifying_key().to_bytes(), 0);
        let source = scripted(vec![page(
            vec![signed_hex(&old, account, NOW - 30, "93.184.216.40:7000")],
            "",
            true,
        )]);
        let mailboxes: Vec<(String, &dyn PageSource)> =
            vec![("m1".to_owned(), &source as &dyn PageSource)];
        let listing = list(&chain, &mailboxes, GENESIS, NOW).await.unwrap();
        assert!(listing.records.is_empty());
    }
    #[tokio::test]
    async fn the_storage_node_list_reads_the_mailboxes_over_http_and_follows_the_cursor() {
        use crate::storage_mailboxes::{list_storage_nodes, test_server};
        use std::sync::Arc;

        let chain = Chain::new();
        let account = [1u8; 32];
        let old = signer(9);
        let new = signer(2);
        chain.register(account, new.verifying_key().to_bytes(), 0);
        let page_one = format!(
            r#"{{"records":["{}"],"next":"a b/c","complete":false}}"#,
            signed_hex(&old, account, NOW - 30, "93.184.216.40:7000")
        );
        let page_two = format!(
            r#"{{"records":["{}"],"next":"","complete":true}}"#,
            signed_hex(&new, account, NOW - 20, "93.184.216.41:7000")
        );
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_by_server = seen.clone();
        let base = test_server::serve(Arc::new(move |path: &str| {
            seen_by_server.lock().unwrap().push(path.to_owned());
            let body = if path.contains("after=a%20b%2Fc") {
                page_two.clone()
            } else {
                page_one.clone()
            };
            (200, body.into_bytes())
        }))
        .await;

        let listing = list_storage_nodes(
            Arc::new(chain),
            &[base],
            crate::delivery::DeliveryOptions::default(),
            GENESIS,
            NOW,
        )
        .await
        .unwrap();

        assert_eq!(listing.records.len(), 1);
        let (listed, record) = &listing.records[0];
        assert_eq!(*listed, account);
        assert_eq!(record.key, new.verifying_key().to_bytes());
        assert_eq!(record.address, "93.184.216.41:7000");
        assert!(listing
            .problems
            .iter()
            .any(|p| p.ends_with("1 record(s) did not check out and were left aside")));
        let paths = seen.lock().unwrap().clone();
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0], "/storage-records?limit=256");
        assert_eq!(paths[1], "/storage-records?limit=256&after=a%20b%2Fc");
    }

    #[tokio::test]
    async fn an_oversize_page_is_refused_while_it_streams() {
        use crate::storage_mailboxes::{list_storage_nodes, test_server};
        use std::sync::Arc;

        let chain = Chain::new();
        chain.register([1u8; 32], signer(2).verifying_key().to_bytes(), 0);
        let base = test_server::serve(Arc::new(|_path: &str| {
            (
                200,
                vec![b'a'; crate::storage_directory::MAX_PAGE_BYTES + 1],
            )
        }))
        .await;
        let err = list_storage_nodes(
            Arc::new(chain),
            &[base],
            crate::delivery::DeliveryOptions::default(),
            GENESIS,
            NOW,
        )
        .await
        .unwrap_err();
        assert!(err.contains("larger than the directory reads"), "{err}");
    }

    #[tokio::test]
    async fn a_mailbox_answering_with_an_error_status_is_refused() {
        use crate::storage_mailboxes::{list_storage_nodes, test_server};
        use std::sync::Arc;

        let chain = Chain::new();
        chain.register([1u8; 32], signer(2).verifying_key().to_bytes(), 0);
        let base = test_server::serve(Arc::new(|_path: &str| (500, Vec::new()))).await;
        let err = list_storage_nodes(
            Arc::new(chain),
            &[base],
            crate::delivery::DeliveryOptions::default(),
            GENESIS,
            NOW,
        )
        .await
        .unwrap_err();
        assert!(err.contains("HTTP 500"), "{err}");
    }

    #[tokio::test]
    async fn no_configured_mailbox_is_an_error() {
        use crate::storage_mailboxes::list_storage_nodes;
        use std::sync::Arc;

        let chain = Chain::new();
        let err = list_storage_nodes(
            Arc::new(chain),
            &[],
            crate::delivery::DeliveryOptions::default(),
            GENESIS,
            NOW,
        )
        .await
        .unwrap_err();
        assert!(err.contains("no storage mailbox is configured"), "{err}");
    }
}
