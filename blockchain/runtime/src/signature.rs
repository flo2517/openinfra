//! The extrinsic signature type.

use polkadot_sdk::sp_runtime::{
    traits::{Lazy, Verify},
    AccountId32, MultiSignature, MultiSigner,
};

/// ADR-014, ADR-045 §1 and ADR-049 §4: accounts sign with sr25519 or Ed25519.
///
/// `MultiSignature` with its two secp256k1 variants (`Ecdsa`, `Eth`) refused at
/// verification. The wire encoding and the metadata type are
/// `MultiSignature`'s own, so no client changes how it signs.
#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    codec::Encode,
    codec::Decode,
    codec::DecodeWithMemTracking,
    codec::MaxEncodedLen,
)]
pub struct AccountSignature(pub MultiSignature);

impl scale_info::TypeInfo for AccountSignature {
    type Identity = <MultiSignature as scale_info::TypeInfo>::Identity;

    fn type_info() -> scale_info::Type {
        MultiSignature::type_info()
    }
}

impl Verify for AccountSignature {
    type Signer = MultiSigner;

    fn verify<L: Lazy<[u8]>>(&self, msg: L, signer: &AccountId32) -> bool {
        match self.0 {
            MultiSignature::Ed25519(_) | MultiSignature::Sr25519(_) => self.0.verify(msg, signer),
            MultiSignature::Ecdsa(_) | MultiSignature::Eth(_) => false,
        }
    }
}

impl From<MultiSignature> for AccountSignature {
    fn from(signature: MultiSignature) -> Self {
        Self(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::Encode;
    use polkadot_sdk::{
        sp_core::{ecdsa, ed25519, sr25519, Pair},
        sp_runtime::traits::IdentifyAccount,
    };
    use scale_info::TypeInfo;

    fn verifies(signature: MultiSignature, signer: MultiSigner) -> bool {
        let signature = AccountSignature::from(signature);
        signature.verify(&b"probe"[..], &signer.into_account())
    }

    #[test]
    fn sr25519_and_ed25519_verify_and_secp256k1_does_not() {
        let sr = sr25519::Pair::from_seed(&[1; 32]);
        assert!(verifies(sr.sign(b"probe").into(), sr.public().into()));
        let ed = ed25519::Pair::from_seed(&[2; 32]);
        assert!(verifies(ed.sign(b"probe").into(), ed.public().into()));

        let ec = ecdsa::Pair::from_seed(&[3; 32]);
        assert!(!verifies(ec.sign(b"probe").into(), ec.public().into()));
        let eth = ecdsa::KeccakPair::from_seed(&[4; 32]);
        let signature = MultiSignature::Eth(eth.sign(b"probe"));
        assert!(!verifies(signature, MultiSigner::Eth(eth.public())));
    }

    #[test]
    fn the_encoding_and_metadata_type_are_multi_signature_s() {
        let inner: MultiSignature = sr25519::Pair::from_seed(&[1; 32]).sign(b"probe").into();
        assert_eq!(
            AccountSignature::from(inner.clone()).encode(),
            inner.encode()
        );
        assert_eq!(AccountSignature::type_info(), MultiSignature::type_info());
    }
}
