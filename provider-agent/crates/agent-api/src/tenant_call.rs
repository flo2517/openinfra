//! ADR-039 Amendment 3: the Agent's twin of `control-plane/internal/tenantcall`.
//! The same rules, read against the same shared case file
//! (`docs/adr/vectors/tenant-call-cases.txt`), so both sides read one block
//! the same way.
//!
//! - A direct `request_completion` for this lease, signed by the consumer,
//!   wins. Its outcome is not checked (C8).
//! - Otherwise a wrapped call (`act_as`) for this lease by the consumer, or any
//!   unknown wrapper in the block, gives `NotVerified`, never a failure (C11, D2).
//! - A call for another lease never counts (D1). The result does not depend on
//!   the order of the block (D2).
//! - A provider with key history and a different signer is `SignerNotVerified`,
//!   never a failure (C9). "Provider" is the registered public key, 32 bytes.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account(pub [u8; 32]);

/// Marks an extrinsic that is the call itself.
pub const WRAPPER_NONE: &str = "";
/// pallet-keys act_as: a key acting for an identity.
pub const WRAPPER_ACT_AS: &str = "keys.act_as";
/// The call that completes a lease.
pub const COMPLETION_CALL: &str = "lease.request_completion";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub name: String,
    pub lease: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extrinsic {
    pub signer: Account,
    pub wrapper: String,
    pub identity: Account,
    pub inner: Option<Call>,
    pub outer: Option<Call>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Result {
    NotFound,
    Found,
    NotVerified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerResult {
    Matches,
    NotVerified,
    Fails,
}

/// Reads one block for the consumer's completion of one lease. The result does
/// not depend on the order of the extrinsics.
pub fn find_completion(block: &[Extrinsic], consumer: &Account, lease: u64) -> Result {
    let mut direct = false;
    let mut not_verified = false;
    for e in block {
        match e.wrapper.as_str() {
            WRAPPER_NONE => {
                if let Some(c) = &e.outer {
                    if c.name == COMPLETION_CALL && c.lease == lease && e.signer == *consumer {
                        direct = true;
                    }
                }
            }
            WRAPPER_ACT_AS => {
                if let Some(c) = &e.inner {
                    if c.name == COMPLETION_CALL && c.lease == lease && e.identity == *consumer {
                        not_verified = true;
                    }
                }
            }
            _ => not_verified = true,
        }
    }
    if direct {
        Result::Found
    } else if not_verified {
        Result::NotVerified
    } else {
        Result::NotFound
    }
}

pub fn check_signer(signer: &Account, provider: &Account, has_key_history: bool) -> SignerResult {
    if signer == provider {
        SignerResult::Matches
    } else if has_key_history {
        SignerResult::NotVerified
    } else {
        SignerResult::Fails
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: &str = include_str!("../../../../docs/adr/vectors/tenant-call-cases.txt");

    fn who(s: &str) -> Account {
        match s {
            "C" => Account([0xC0; 32]),
            "K" => Account([0x4B; 32]),
            _ => Account([0x01; 32]),
        }
    }

    fn call(s: &str) -> String {
        if s == "rc" {
            COMPLETION_CALL.into()
        } else {
            "other.call".into()
        }
    }

    fn parse_items(items: &str) -> Vec<Extrinsic> {
        if items == "-" {
            return Vec::new();
        }
        items
            .split(';')
            .map(|item| {
                let p: Vec<&str> = item.split(',').collect();
                match p[0] {
                    "u" => Extrinsic {
                        signer: who("K"),
                        wrapper: "unknown.wrap".into(),
                        identity: who("K"),
                        inner: None,
                        outer: None,
                    },
                    "d" => Extrinsic {
                        signer: who(p[1]),
                        wrapper: WRAPPER_NONE.into(),
                        identity: who("K"),
                        inner: None,
                        outer: Some(Call {
                            name: call(p[3]),
                            lease: p[2].parse().unwrap(),
                        }),
                    },
                    "w" => Extrinsic {
                        signer: who("K"),
                        wrapper: WRAPPER_ACT_AS.into(),
                        identity: who(p[1]),
                        inner: Some(Call {
                            name: call(p[3]),
                            lease: p[2].parse().unwrap(),
                        }),
                        outer: None,
                    },
                    other => panic!("unknown item {other}"),
                }
            })
            .collect()
    }

    fn expected(s: &str) -> Result {
        match s {
            "found" => Result::Found,
            "not_verified" => Result::NotVerified,
            _ => Result::NotFound,
        }
    }

    #[test]
    fn the_shared_cases_give_the_same_answers_as_the_go_reader() {
        let mut n = 0;
        for line in CASES.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('|').map(|s| s.trim()).collect();
            assert_eq!(f.len(), 4, "bad case line {line}");
            let lease: u64 = f[1].parse().unwrap();
            let got = find_completion(&parse_items(f[2]), &who("C"), lease);
            assert_eq!(got, expected(f[3]), "case {}", f[0]);
            n += 1;
        }
        assert!(n >= 15, "only {n} cases read");
    }

    #[test]
    fn the_result_does_not_depend_on_order() {
        let block = parse_items("u;w,C,1,rc;d,C,1,rc");
        let mut rev = block.clone();
        rev.reverse();
        assert_eq!(
            find_completion(&block, &who("C"), 1),
            find_completion(&rev, &who("C"), 1)
        );
    }

    #[test]
    fn a_provider_with_key_history_is_never_shown_as_failed() {
        let provider = Account([0x77; 32]);
        let other = Account([0x88; 32]);
        assert_eq!(
            check_signer(&other, &provider, true),
            SignerResult::NotVerified
        );
        assert_eq!(check_signer(&other, &provider, false), SignerResult::Fails);
        assert_eq!(
            check_signer(&provider, &provider, true),
            SignerResult::Matches
        );
    }
}
