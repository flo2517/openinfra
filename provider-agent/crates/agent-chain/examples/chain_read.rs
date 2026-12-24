//! Test tool of the upgrade rehearsal: what the Agent's own readers see, through its light client and
//! through a node. chain_read <chain-spec.json> <rpc> <lease-id>...

use std::time::{Duration, Instant};

use agent_chain::{
    encryption::read_onchain_key,
    payout::{discover, read_metering_floor, Discovery},
    source_light::LightClientSource,
    source_operator::OperatorNodeSource,
    verifier::{
        ChainVerifier, ExpectedRuntimeVersion, EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION,
    },
    ChainSpecDocument,
};
use agent_core::{ChainSettings, ChainSource};

async fn read(chain: &dyn ChainVerifier, leases: &[u64]) -> Vec<String> {
    let mut out = vec![];
    let version = chain.runtime_version().await.expect("version");
    out.push(format!(
        "version {}/{}",
        version.spec_version, version.transaction_version
    ));
    out.push(format!(
        "ready {:?}",
        chain.readiness().await.map_err(|e| e.to_string())
    ));
    out.push(format!(
        "validators {}",
        chain
            .read_active_validator_set()
            .await
            .expect("validators")
            .len()
    ));
    for &id in leases {
        let lease = chain.read_lease(id).await.expect("lease").expect("present");
        let hexed = hex::encode;
        out.push(format!(
            "lease {id} {:?} {}..{} provider {} consumer {} scheduled {:?} gpus {} confirmed {}",
            lease.state,
            lease.start,
            lease.end,
            hexed(lease.provider),
            hexed(lease.consumer),
            chain
                .read_scheduled(id)
                .await
                .expect("scheduled")
                .map(|s| (s.cpu, s.ram, s.storage)),
            chain.read_scheduled_gpus(id).await.expect("gpus"),
            chain.read_confirmation(id).await.expect("confirmation"),
        ));
        out.push(format!(
            "  floor {:?} key {:?}",
            read_metering_floor(chain, &lease.provider, id)
                .await
                .map_err(|e| e.to_string()),
            read_onchain_key(chain, &lease.provider)
                .await
                .expect("key")
                .map(|k| k.len()),
        ));
        let mut found = Discovery::default();
        discover(chain, &lease.provider, &mut found)
            .await
            .expect("holds");
    }
    out
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let leases: Vec<u64> = args[2..].iter().map(|a| a.parse().unwrap()).collect();
    let node = OperatorNodeSource::connect(&ChainSettings {
        source: ChainSource::OperatorNode,
        operator_node_endpoint: args[1].clone(),
        ..ChainSettings::default()
    })
    .await
    .expect("node");
    let spec = ChainSpecDocument::load(std::path::Path::new(&args[0])).expect("spec");
    let light = LightClientSource::connect_with_gates(
        spec,
        ExpectedRuntimeVersion {
            spec_version: EXPECTED_SPEC_VERSION,
            transaction_version: EXPECTED_TRANSACTION_VERSION,
        },
        ChainSettings::default().max_finality_lag,
        Duration::from_secs(ChainSettings::default().max_finality_stale_secs),
    )
    .await
    .expect("light client");
    let start = Instant::now();
    let reference = node.finalized_head().await.expect("head").number;
    loop {
        match light.finalized_head().await {
            Ok(head) if head.number + 3 >= reference => break,
            other => assert!(start.elapsed() < Duration::from_secs(120), "{other:?}"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    eprintln!(
        "light client at block {reference} after {:?}",
        start.elapsed()
    );
    let (a, b) = (read(&light, &leases).await, read(&node, &leases).await);
    for (light, node) in a.iter().zip(&b) {
        println!("{light}");
        if light != node {
            println!("DIFFERS {node}");
        }
    }
}
