//! OpenInfra Network local Substrate development node.

mod chain_spec;
mod cli;
mod command;
mod network_policy;
mod rpc;
mod service;

// clippy::result_large_err: the Err type of sc_cli::Result (176 bytes) is
// an SDK type this node cannot shrink or box -- see command.rs's run()
// for the full justification.
#[allow(clippy::result_large_err)]
fn main() -> polkadot_sdk::sc_cli::Result<()> {
    command::run()
}
