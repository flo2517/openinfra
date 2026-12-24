//! A storage node for a local test of the ADR-080 challenge against real
//! validators: `TestARoundWithTheNode` in the Control Plane's
//! `internal/storagevalidator` runs it. It is not part of the Agent.
//!
//! - `prepare <dir> <plan.json>` stores the files of each owner and prints the
//!   node's key and, for each blob, what a commitment needs of it;
//! - `attend <dir> <duty.json>` answers each validator of one round and prints,
//!   for each, `null` or why it was not answered.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use agent_core::identity::{Ed25519IdentityManager, IdentityManager};
use agent_storage::attend::{Duty, Held, Responder, Validator};
use agent_storage::challenge::{Blob, Entry, Sums};
use agent_storage::merkle;
use agent_storage::store::{Limits, Store};
use serde_json::{json, Value};

fn hash(value: &Value) -> anyhow::Result<[u8; 32]> {
    let mut out = [0; 32];
    hex::decode_to_slice(value.as_str().unwrap_or_default(), &mut out)?;
    Ok(out)
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn open(dir: &Path, owners: &[[u8; 32]]) -> anyhow::Result<Arc<Store>> {
    Ok(Store::open(
        &dir.join("store"),
        Limits {
            quota_bytes: 1 << 30,
            min_blob_bytes: 1,
            max_blob_bytes: 64 << 20,
            tenants: owners.iter().map(|owner| (*owner, 1 << 30)).collect(),
            grant_keys: HashMap::new(),
        },
    )?)
}

async fn prepare(dir: &Path, plan: &Value) -> anyhow::Result<Value> {
    let identity = Ed25519IdentityManager::generate(dir.join("node.key"))?;
    let owners = list(&plan["owners"])
        .iter()
        .map(|owner| hash(&owner["owner"]))
        .collect::<anyhow::Result<Vec<_>>>()?;
    std::fs::create_dir_all(dir.join("store"))?;
    let store = open(dir, &owners)?;
    let mut out = Vec::new();
    for (owner, planned) in owners.iter().zip(list(&plan["owners"])) {
        let mut blobs = Vec::new();
        for file in list(&planned["files"]) {
            let data = std::fs::read(file.as_str().unwrap_or_default())?;
            let leaves: Vec<_> = data
                .chunks(merkle::LEAF_BYTES)
                .map(merkle::leaf_hash)
                .collect();
            let id = merkle::root(&leaves).ok_or_else(|| anyhow::anyhow!("an empty file"))?;
            let mut upload = store.begin_put(*owner, id, data.len() as u64).await?;
            upload.write(&data).await?;
            upload.commit().await?;
            // As a node does when it accepts a commitment.
            let challenge = store.challenge_leaves(owner, &id, None).await?;
            let blob =
                Blob::from_leaves(id, challenge).ok_or_else(|| anyhow::anyhow!("an empty blob"))?;
            blobs.push(json!({
                "id": hex::encode(id),
                "root": hex::encode(blob.root()),
                "leaves": blob.leaf_count(),
            }));
        }
        out.push(blobs);
    }
    Ok(json!({ "key": identity.get_public_key().await?, "blobs": out }))
}

async fn attend(dir: &Path, duty: &Value) -> anyhow::Result<Value> {
    let identity = Arc::new(Ed25519IdentityManager::new(dir.join("node.key"))?);
    let public_key = hash(&Value::String(identity.get_public_key().await?))?;
    let mut held = Vec::new();
    for tenant in list(&duty["held"]) {
        let entries = list(&tenant["blobs"])
            .iter()
            .map(|blob| {
                Ok(Entry {
                    blob_id: hash(&blob["id"])?,
                    root: hash(&blob["root"])?,
                    leaves: blob["leaves"].as_u64().unwrap_or_default(),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        held.push(Held {
            tenant: hash(&tenant["tenant"])?,
            owner: hash(&tenant["owner"])?,
            sums: Sums::new(entries).ok_or_else(|| anyhow::anyhow!("a bad commitment"))?,
        });
    }
    let owners: Vec<_> = held.iter().map(|held| held.owner).collect();
    let committee = list(&duty["validators"])
        .iter()
        .map(|validator| {
            Ok(Validator {
                account: hash(&validator["account"])?,
                key: hash(&validator["key"])?,
                address: validator["address"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    // The validators of the test listen on loopback.
    let node = Arc::new(Responder::new(
        identity,
        public_key,
        open(dir, &owners)?,
        true,
    ));
    let duty = Duty {
        genesis: hash(&duty["genesis"])?,
        round: duty["round"].as_u64().unwrap_or_default(),
        seed: hash(&duty["seed"])?,
        node: hash(&duty["node"])?,
        held,
    };
    let results = node.attend_round(Arc::new(duty), committee).await;
    Ok(results
        .into_iter()
        .map(|result| result.err().map(|error| error.to_string()))
        .collect())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    agent_tls::install_default_crypto_provider();
    let args: Vec<String> = std::env::args().collect();
    let [_, command, dir, input] = args.as_slice() else {
        anyhow::bail!("usage: prepare|attend <dir> <input.json>");
    };
    let input: Value = serde_json::from_slice(&std::fs::read(input)?)?;
    let out = match command.as_str() {
        "prepare" => prepare(Path::new(dir), &input).await?,
        "attend" => attend(Path::new(dir), &input).await?,
        other => anyhow::bail!("unknown command {other}"),
    };
    println!("{out}");
    Ok(())
}
