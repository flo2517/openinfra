//! The reading side of the storage directory: what the mailboxes say about where storage
//! nodes are, merged into one listing. It is the Rust counterpart of the Go directory's
//! listing (ADR-068 Amendment 3). A mailbox is believed about nothing: every record is
//! checked by the caller's verifier (the record's signature, its date and the account's
//! present key), and a record that does not check out is left aside and counted. A mailbox
//! can still withhold a record or serve an older one, so what the mailboxes disagree about is
//! reported as a problem, never hidden.
//!
//! This module reads no chain and dials nothing: the page source and the verifier are the
//! caller's, so the merge can be tested with fakes.

use std::collections::{BTreeMap, BTreeSet};

/// Records per page the directory asks for.
pub const PAGE_SIZE: usize = 256;
/// Pages one listing reads at most: a mailbox holds at most 4096 records.
pub const MAX_PAGES: usize = 32;
/// Bytes one page may carry: 256 records of 1024 bytes, in hex.
pub const MAX_PAGE_BYTES: usize = 1 << 20;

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

/// A record the caller's verifier accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub account: [u8; 32],
    pub signed_at: u64,
    pub address: String,
}

/// What one mailbox holds: the newest valid record of each account, and what is wrong with
/// its answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MailboxListing {
    pub held: BTreeMap<[u8; 32], Verified>,
    pub problems: Vec<String>,
}

/// Reads every page of one mailbox. `page` answers one page after the cursor (none for the
/// first); a failed page fails the mailbox's whole listing. `verify` checks one record given
/// as bytes.
pub fn read_mailbox(
    name: &str,
    mut page: impl FnMut(Option<&str>) -> Result<Page, String>,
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
        let answer = page(after.as_deref())?;
        incomplete |= !answer.complete;
        for text in &answer.records {
            let checked = hex_decode(text).and_then(|wire| verify(&wire));
            match checked {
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

/// The merged listing of every mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// The newest valid record of each account, in account order.
    pub records: Vec<([u8; 32], Verified)>,
    /// Why the records may not be all of them, or not the latest. Empty means every mailbox
    /// answered completely, with the same accounts and addresses.
    pub problems: Vec<String>,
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

/// The distinct addresses of a listing, so that an address named by many accounts is
/// dialled once.
pub fn distinct_addresses(listing: &Listing) -> Vec<String> {
    let set: BTreeSet<&str> = listing
        .records
        .iter()
        .map(|(_, record)| record.address.as_str())
        .collect();
    set.into_iter().map(str::to_owned).collect()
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

    fn record_hex(account: u8, signed_at: u64, address: &str) -> String {
        // The fake's wire is "<account>|<time>|<address>", hex-encoded, for the fake verifier.
        let wire = format!("{account}|{signed_at}|{address}");
        wire.bytes().map(|b| format!("{b:02x}")).collect()
    }

    fn verify_fake(wire: &[u8]) -> Option<Verified> {
        let text = std::str::from_utf8(wire).ok()?;
        let mut parts = text.splitn(3, '|');
        let account: u8 = parts.next()?.parse().ok()?;
        let signed_at: u64 = parts.next()?.parse().ok()?;
        let address = parts.next()?.to_owned();
        Some(Verified {
            account: [account; 32],
            signed_at,
            address,
        })
    }

    fn one_page(records: Vec<String>, next: &str, complete: bool) -> Page {
        Page {
            records,
            next: next.to_owned(),
            complete,
        }
    }

    #[test]
    fn the_newest_valid_record_of_each_account_is_kept() {
        let mut pages = vec![Ok(one_page(
            vec![
                record_hex(1, 10, "10.1.1.1:9000"),
                record_hex(1, 30, "10.1.1.2:9000"),
                record_hex(1, 20, "10.1.1.3:9000"),
            ],
            "",
            true,
        ))]
        .into_iter();
        let held = read_mailbox("a", |_| pages.next().unwrap(), verify_fake).unwrap();
        assert_eq!(held.held[&[1u8; 32]].address, "10.1.1.2:9000");
        assert!(held.problems.is_empty());
    }

    #[test]
    fn a_record_that_does_not_check_out_is_left_aside_and_reported() {
        let mut pages = vec![Ok(one_page(
            vec![
                record_hex(1, 10, "10.1.1.1:9000"),
                "zz".to_owned(),
                "0a0b".to_owned(),
            ],
            "",
            true,
        ))]
        .into_iter();
        let held = read_mailbox("a", |_| pages.next().unwrap(), verify_fake).unwrap();
        assert_eq!(held.held.len(), 1);
        assert!(held
            .problems
            .iter()
            .any(|p| p.contains("2 record(s) did not check out")));
    }

    #[test]
    fn a_list_that_goes_backwards_stops_and_says_so() {
        let mut pages = vec![
            Ok(one_page(
                vec![record_hex(1, 10, "10.1.1.1:9000")],
                "k2",
                false,
            )),
            Ok(one_page(
                vec![record_hex(2, 10, "10.1.1.2:9000")],
                "k1",
                false,
            )),
        ]
        .into_iter();
        let held = read_mailbox("a", |_| pages.next().unwrap(), verify_fake).unwrap();
        assert_eq!(held.held.len(), 2, "the second page's records are kept");
        assert!(held.problems.iter().any(|p| p.contains("goes backwards")));
    }

    #[test]
    fn a_list_that_never_ends_is_cut_at_the_page_bound() {
        let mut reads = 0usize;
        let held = read_mailbox(
            "a",
            |after| {
                reads += 1;
                // Zero-padded, so that the cursors order as numbers, as the mailboxes' do.
                let next = format!(
                    "k{:04}",
                    after.map_or(0, |a| a[1..].parse::<usize>().unwrap() + 1)
                );
                Ok(one_page(Vec::new(), &next, true))
            },
            verify_fake,
        )
        .unwrap();
        assert_eq!(reads, MAX_PAGES);
        assert!(held.problems.iter().any(|p| p.contains("does not end")));
    }

    #[test]
    fn a_failed_page_fails_that_mailbox_only() {
        let answers = vec![
            ("a".to_owned(), Err("it answered 500".to_owned())),
            (
                "b".to_owned(),
                read_mailbox(
                    "b",
                    |_| Ok(one_page(vec![record_hex(3, 5, "10.3.3.3:9000")], "", true)),
                    verify_fake,
                ),
            ),
        ];
        let listing = merge(answers).unwrap();
        assert_eq!(listing.records.len(), 1);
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
        let a = read_mailbox(
            "a",
            |_| {
                Ok(one_page(
                    vec![
                        record_hex(1, 50, "10.1.1.9:9000"),
                        record_hex(2, 5, "10.2.2.2:9000"),
                    ],
                    "",
                    true,
                ))
            },
            verify_fake,
        );
        let b = read_mailbox(
            "b",
            |_| Ok(one_page(vec![record_hex(1, 10, "10.1.1.1:9000")], "", true)),
            verify_fake,
        );
        let listing = merge(vec![("a".to_owned(), a), ("b".to_owned(), b)]).unwrap();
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
    fn an_address_named_by_many_accounts_is_dialled_once() {
        let a = read_mailbox(
            "a",
            |_| {
                Ok(one_page(
                    vec![
                        record_hex(1, 1, "10.9.9.9:9000"),
                        record_hex(2, 1, "10.9.9.9:9000"),
                        record_hex(3, 1, "10.8.8.8:9000"),
                    ],
                    "",
                    true,
                ))
            },
            verify_fake,
        );
        let listing = merge(vec![("a".to_owned(), a)]).unwrap();
        assert_eq!(
            distinct_addresses(&listing),
            vec!["10.8.8.8:9000", "10.9.9.9:9000"]
        );
    }
}
