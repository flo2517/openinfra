//! Suite 118 only: puts a certificate of the suite's own making in a stopped
//! Agent's state, in place of the one the Control Plane issued, so that the
//! suite can start an Agent whose certificate has run out without waiting a day.
//!
//! store_leaf <state path> <certificate.pem> <key.pem> <serial> <expiry, unix seconds>

use agent_core::local_state::{LeafCertificate, LocalState};
use std::error::Error;
use std::fs::read_to_string;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [state, certificate, key, serial, expiry] = args.as_slice() else {
        return Err("five arguments are needed, see the source".into());
    };
    let state = LocalState::open(state)?;
    let before = state
        .leaf_certificate()?
        .ok_or("this state holds no certificate: the Agent never joined")?;
    state.store_leaf_certificate(&LeafCertificate {
        private_key_pem: read_to_string(key)?,
        certificate_pem: read_to_string(certificate)?,
        serial: serial.clone(),
        expires_at_unix: expiry.parse()?,
    })?;
    println!(
        "certificate {} (expiry {}) replaced by {serial} (expiry {expiry})",
        before.serial, before.expires_at_unix
    );
    Ok(())
}
