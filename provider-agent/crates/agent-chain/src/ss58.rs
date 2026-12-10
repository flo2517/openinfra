//! SS58 address encoding for the light-client JSON-RPC surface.
//!
//! smoldot 0.19's JSON-RPC `system_accountNextIndex` takes its account
//! parameter as an SS58 address ONLY -- smoldot's `json_rpc` AccountId
//! deserializer runs `ss58::decode` with no hex fallback -- so passing the
//! raw `0x`-hex public key fails with "Invalid method parameter(s)"
//! (-32602). The Compose dev stack's own node rejects hex the same way
//! ("Base 58 requirement is violated" -- confirmed directly against the
//! running openinfra-dev node in #305's live run), so BOTH chain sources
//! must SS58-encode the account for the nonce read. Passing hex is exactly
//! how #305's first live run found it: the light-client source's
//! `account_nonce` passed hex, so every light-client provider-signed write
//! (bond_stake, deploy confirmations, abandonment) died at the nonce read
//! while the mock-based tests (a fake JSON-RPC server that accepts anything)
//! stayed green.
//!
//! The encoding mirrors smoldot's own `identity::ss58::encode` byte for
//! byte, because the consumer's verifier is smoldot's `decode`: it checks
//! the checksum with its `calculate_checksum` -- BLAKE2b-512 over the
//! message `b"SS58PRE" ++ (prefix ++ public_key)`, first 2 bytes, via
//! blake2-rfc's `Blake2b::new(64)` (unkeyed: `with_key(nn, &[])`, so the
//! consecutive `update` calls are a plain message concatenation -- the same
//! crate and call shape this module uses, so the checksum is identical by
//! construction). The address is base58(prefix_byte ++ public_key ++
//! checksum).
//!
//! The prefix: the chain spec declares no `ss58Format` property (the
//! exported openinfra-dev spec's properties carry only tokenSymbol /
//! tokenDecimals), and smoldot's decode does not check the prefix against
//! the chain (its own TODO) -- 42, the SS58 registry's generic prefix, is
//! used so the address is well-formed; the account BYTES are what the
//! nonce lookup keys on.
//!
//! base58 is hand-rolled per this crate's J2/OQ2 practice
//! (docs/228-phase-a-design.md: hand-rolled codecs pinned by golden
//! vectors, no new lockfile package -- agent-chain's Cargo.toml keeps
//! smoldot's transitive closure untouched). The golden vectors in the
//! tests below were computed with an independent Python implementation
//! (int-based base58 + `hashlib.blake2b`), not with this module.

/// The SS58 registry's generic prefix (the chain spec declares no
/// `ss58Format`; smoldot's decode does not check the prefix -- see the
/// module doc).
const SS58_PREFIX: u8 = 42;

/// The base58 alphabet (Bitcoin's, same as the SS58 spec's).
const B58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Encodes a 32-byte chain account as an SS58 address -- the form
/// smoldot's JSON-RPC `system_accountNextIndex` accepts (see the module
/// doc for why hex does not work).
pub fn ss58_address(account: &[u8; 32]) -> String {
    let mut bytes = Vec::with_capacity(1 + account.len() + 2);
    bytes.push(SS58_PREFIX);
    bytes.extend_from_slice(account);
    let checksum = checksum(&bytes);
    bytes.extend_from_slice(&checksum);
    base58_encode(&bytes)
}

/// The SS58 checksum: the first 2 bytes of BLAKE2b-512 over the message
/// `b"SS58PRE" ++ data` -- smoldot's `calculate_checksum` shape, byte for
/// byte (same crate, same unkeyed `Blake2b::new(64)` + `update` calls).
fn checksum(data: &[u8]) -> [u8; 2] {
    use blake2_rfc::blake2b::Blake2b;
    let mut hasher = Blake2b::new(64);
    hasher.update(b"SS58PRE");
    hasher.update(data);
    let hash = hasher.finalize();
    let mut out = [0u8; 2];
    out.copy_from_slice(&hash.as_bytes()[..2]);
    out
}

/// Base58-encodes bytes (Bitcoin's alphabet): leading zero bytes become
/// '1' characters, the rest is big-endian repeated division by 58 with the
/// remainders reversed into alphabet indices. Hand-rolled per the module
/// doc's J2/OQ2 note -- no new dependency, pinned by the golden vectors.
fn base58_encode(bytes: &[u8]) -> String {
    let mut zeros = 0;
    for &byte in bytes {
        if byte == 0 {
            zeros += 1;
        } else {
            break;
        }
    }
    let mut digits: Vec<u8> = Vec::new();
    let mut num: Vec<u8> = bytes[zeros..].to_vec();
    while !num.is_empty() {
        let mut remainder = 0u16;
        let mut quotient = Vec::with_capacity(num.len());
        for &byte in &num {
            let accumulated = (remainder << 8) | u16::from(byte);
            quotient.push((accumulated / 58) as u8);
            remainder = accumulated % 58;
        }
        digits.push(remainder as u8);
        let start = quotient
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(quotient.len());
        num = quotient[start..].to_vec();
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &digit in digits.iter().rev() {
        out.push(B58_ALPHABET[usize::from(digit)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The golden vectors were computed with an independent Python
    /// implementation (int-based base58 + hashlib.blake2b(b"SS58PRE" ++
    /// data, digest_size=64)[:2]), NOT with this module -- see the module
    /// doc. They pin the encoding smoldot's `decode` accepts.
    #[test]
    fn ss58_addresses_match_the_independent_oracle() {
        let mut ones = [0u8; 32];
        ones.fill(1);
        assert_eq!(
            ss58_address(&ones),
            "5C62Ck4UrFPiBtoCmeSrgF7x9yv9mn38446dhCpsi2mLHiFT"
        );
        assert_eq!(
            ss58_address(&[0u8; 32]),
            "5C4hrfjw9DjXZTzV3MwzrrAr9P1MJhSrvWGWqi1eSuyUpnhM"
        );
        let sequential: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            ss58_address(&sequential),
            "5C4iA2und8WV6mbvTBYupm2eZwtxk3wCYUM2SFHXSyQuapGp"
        );
    }

    #[test]
    fn base58_matches_the_independent_oracle() {
        assert_eq!(base58_encode(b"abc"), "ZiCa");
        assert_eq!(base58_encode(&[0x00, 0x01]), "12");
        assert_eq!(base58_encode(&[0x00, 0x00]), "11");
        assert_eq!(base58_encode(&[0x00]), "1");
    }

    /// The checksum mirrors smoldot's calculate_checksum: BLAKE2b-512 over
    /// `b"SS58PRE" ++ data`, first 2 bytes. Pinned against the known
    /// BLAKE2b-512("") digest's first 2 bytes under the same message
    /// prefix shape... concretely: for data = b"", the checksum is
    /// blake2b512(b"SS58PRE")[..2], recomputed here with the same crate
    /// call shape smoldot uses.
    #[test]
    fn checksum_mirrors_smoldots_calculate_checksum() {
        use blake2_rfc::blake2b::Blake2b;
        let mut hasher = Blake2b::new(64);
        hasher.update(b"SS58PRE");
        let expected = {
            let hash = hasher.finalize();
            [hash.as_bytes()[0], hash.as_bytes()[1]]
        };
        assert_eq!(checksum(b""), expected);
    }
}
