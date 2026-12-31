//! Test tool of the finality recovery rehearsal (tests/e2e/finality-recovery.sh): the finalized block each of
//! the Agent's two chain sources sees, one line every five seconds, `light <n|-> node <n|->`.
//! finalized_heads <chain-spec.json> <rpc>

use std::time::Duration;

use agent_chain::{
    source_light::LightClientSource,
    source_operator::OperatorNodeSource,
    verifier::{
        ChainVerifier, ExpectedRuntimeVersion, EXPECTED_SPEC_VERSION, EXPECTED_TRANSACTION_VERSION,
    },
    ChainSpecDocument,
};
use agent_core::{ChainSettings, ChainSource};

async fn head(chain: &dyn ChainVerifier) -> String {
    match chain.finalized_head().await {
        Ok(head) => head.number.to_string(),
        Err(error) => {
            eprintln!("{error}");
            "-".into()
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let settings = ChainSettings {
        source: ChainSource::OperatorNode,
        operator_node_endpoint: args[1].clone(),
        ..ChainSettings::default()
    };
    let node = OperatorNodeSource::connect(&settings).await.expect("node");
    let spec = ChainSpecDocument::load(std::path::Path::new(&args[0])).expect("spec");
    let light = LightClientSource::connect_with_gates(
        spec,
        ExpectedRuntimeVersion {
            spec_version: EXPECTED_SPEC_VERSION,
            transaction_version: EXPECTED_TRANSACTION_VERSION,
        },
        settings.max_finality_lag,
        Duration::from_secs(settings.max_finality_stale_secs),
    )
    .await
    .expect("light client");
    loop {
        println!("light {} node {}", head(&light).await, head(&node).await);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
