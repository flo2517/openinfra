//! Suite 99 only: a mesh peer record signed with an Agent's key, saying what
//! the suite wants, so that it can show what a peer refuses (ADR-065). It needs
//! the sender's private identity key, as the sender's own Agent does.
//!
//! mesh_record <sender-identity-key> <recipient-encryption-key> <genesis>
//!     <consumer> <network-tag> <sender-lease> <recipient-lease> <sender-wg-key>
//!     <recipient-wg-key> <sequence> <deadline-block> <ip:port>
//!
//! Keys and hashes are 64 hex characters. Prints the record in hex.

use std::error::Error;
use std::path::Path;

use agent_chain::encryption::load_or_generate_key_pair;
use agent_chain::hybridkem;
use agent_chain::peer_record::{seal, Direction};
use agent_core::identity::Ed25519IdentityManager;

fn bytes32(text: &str) -> Result<[u8; 32], Box<dyn Error>> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    Ok(<[u8; 32]>::try_from(hex::decode(text)?.as_slice())?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [identity, encryption, genesis, consumer, tag, sender, recipient, sender_key, recipient_key, sequence, deadline, endpoint] =
        args.as_slice()
    else {
        return Err("twelve arguments are needed, see the source".into());
    };
    // Both files must exist: a generated key would sign or seal for nobody.
    for file in [identity, encryption] {
        if !Path::new(file).is_file() {
            return Err(format!("{file}: no such key file").into());
        }
    }
    let identity = Ed25519IdentityManager::new(identity.into())?;
    let (_, encryption) = load_or_generate_key_pair(Path::new(encryption))?;
    let direction = Direction {
        genesis: bytes32(genesis)?,
        consumer: bytes32(consumer)?,
        network_tag: bytes32(tag)?,
        sender_lease_id: sender.parse()?,
        recipient_lease_id: recipient.parse()?,
        sender_key: bytes32(sender_key)?,
        recipient_key: bytes32(recipient_key)?,
    };
    // No encapsulation: the sender holds the higher slot.
    let record = seal::<Ed25519IdentityManager>(
        &identity,
        &direction,
        sequence.parse()?,
        deadline.parse()?,
        &hybridkem::PublicKey::from_bytes(&encryption.to_bytes())?,
        Some(endpoint.parse()?),
        None,
    )
    .await?;
    println!("{}", hex::encode(record));
    Ok(())
}
