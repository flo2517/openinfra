use crate::{
    chain_spec,
    cli::{Cli, Subcommand},
    network_policy, service,
};
use polkadot_sdk::{sc_cli::SubstrateCli, sc_service::PartialComponents, *};

impl SubstrateCli for Cli {
    fn impl_name() -> String {
        "OpenInfra Node".into()
    }
    fn impl_version() -> String {
        env!("SUBSTRATE_CLI_IMPL_VERSION").into()
    }
    fn description() -> String {
        env!("CARGO_PKG_DESCRIPTION").into()
    }
    fn author() -> String {
        "OpenInfra Network contributors".into()
    }
    fn support_url() -> String {
        "https://github.com/openinfra/network/issues".into()
    }
    fn copyright_start_year() -> i32 {
        2026
    }

    fn load_spec(&self, id: &str) -> Result<Box<dyn sc_service::ChainSpec>, String> {
        Ok(match id {
            "" | "dev" | "openinfra-dev" => Box::new(chain_spec::development_chain_spec()?),
            "local" | "openinfra-local" => Box::new(chain_spec::local_testnet_chain_spec()?),
            "public-testnet" | "openinfra-testnet" => {
                Box::new(chain_spec::public_testnet_chain_spec()?)
            }
            path => Box::new(chain_spec::ChainSpec::from_json_file(path.into())?),
        })
    }
}

// clippy::result_large_err fires on run() itself and on the eight
// closures below (their inferred Result<_, sc_cli::Error> is fixed by
// sc-cli's Runner::async_run/sync_run bounds). The Err type
// (polkadot_cli::Error, 176 bytes) is an SDK type: the signatures are
// dictated by the substrate CLI API, and boxing them would change the
// error mapping at every call site -- the `?` operators here convert
// into sc_cli::Error, which has no From<Box<dyn Error>>, and routing
// through its Application variant would change the displayed errors --
// i.e. an observable behavior change. Same external-type justification
// as provider-agent's agent-api crate (see its lib.rs header). The lint
// newly fires here under the clippy 1.98.0 tightening documented in
// .github/workflows/ci.yml; this job had no clippy step until the
// review of #308, so the debt was never seen by CI.
#[allow(clippy::result_large_err)]
pub fn run() -> sc_cli::Result<()> {
    let cli = Cli::from_args();
    match &cli.subcommand {
        Some(Subcommand::Key(cmd)) => cmd.run(&cli),
        Some(Subcommand::ExportChainSpec(cmd)) => cmd.run(cli.load_spec(&cmd.chain)?),
        Some(Subcommand::CheckBlock(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let PartialComponents {
                    client,
                    task_manager,
                    import_queue,
                    ..
                } = service::new_partial(&config)?;
                Ok((cmd.run(client, import_queue), task_manager))
            })
        }
        Some(Subcommand::ExportBlocks(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let PartialComponents {
                    client,
                    task_manager,
                    ..
                } = service::new_partial(&config)?;
                Ok((cmd.run(client, config.database), task_manager))
            })
        }
        Some(Subcommand::ExportState(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let PartialComponents {
                    client,
                    task_manager,
                    ..
                } = service::new_partial(&config)?;
                Ok((cmd.run(client, config.chain_spec), task_manager))
            })
        }
        Some(Subcommand::ImportBlocks(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let PartialComponents {
                    client,
                    task_manager,
                    import_queue,
                    ..
                } = service::new_partial(&config)?;
                Ok((cmd.run(client, import_queue), task_manager))
            })
        }
        Some(Subcommand::PurgeChain(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.sync_run(|config| cmd.run(config.database))
        }
        Some(Subcommand::Revert(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.async_run(|config| {
                let PartialComponents {
                    client,
                    task_manager,
                    backend,
                    ..
                } = service::new_partial(&config)?;
                Ok((cmd.run(client, backend, None), task_manager))
            })
        }
        Some(Subcommand::ChainInfo(cmd)) => {
            let runner = cli.create_runner(cmd)?;
            runner.sync_run(|config| cmd.run::<openinfra_runtime::interface::OpaqueBlock>(&config))
        }
        Some(Subcommand::Benchmark(cmd)) => {
            // Issue #253: the benchmarking entry point. The node carries NO
            // runtime-benchmarks feature of its own (see its Cargo.toml
            // comment for the SDK 2606 graph reason): the benchmarking WASM
            // blob is built separately and fed in via the CLI's
            // `--runtime <blob>` option; the genesis state then comes from
            // the blob's own BuildGenesisConfig runtime API (the CLI's
            // `--genesis-builder` default, dev preset). Without `--runtime`
            // the chain-spec path is used as usual.
            // The variant is boxed (clippy::large_enum_variant, see
            // cli.rs); deref once so create_runner and the inner match
            // see the BenchmarkCmd itself (CliConfiguration is not
            // implemented for Box<BenchmarkCmd>).
            let cmd = &**cmd;
            let runner = cli.create_runner(cmd)?;
            runner.sync_run(|config| {
                match cmd {
                    polkadot_sdk::frame_benchmarking_cli::BenchmarkCmd::Pallet(cmd) => {
                        // `--runtime` takes precedence over the chain spec:
                        // pass None so the CLI's state handler falls through
                        // to the blob (it checks an API-passed chain spec
                        // first, then `--chain`, then `--runtime`).
                        let chain_spec = if cmd.runtime.is_some() {
                            None
                        } else {
                            Some(config.chain_spec)
                        };
                        // BlakeTwo256: the runtime's Hashing (the
                        // SolochainDefaultConfig prelude); () extra host
                        // functions -- the same pairing polkadot-cli uses.
                        cmd.run_with_spec::<polkadot_sdk::sp_runtime::traits::BlakeTwo256, ()>(
                            chain_spec,
                        )
                    }
                    _ => Err(sc_cli::Error::Input(
                        "Only `benchmark pallet` is wired in this node; the CI benchmarking \
                         job (issue #253) runs the pallet suite."
                            .into(),
                    )),
                }
            })
        }
        None => {
            let runner = cli.create_runner(&cli.run)?;
            runner.run_node_until_exit(|config| async move {
                // ADR-048 §3 (issue #242 step 4): refuse QUIC/WebRTC multiaddrs
                // in listen, public, boot-node, reserved-node and IPFS-boot-node
                // addresses before any network I/O, on either network backend.
                network_policy::validate_network_config(&config.network)
                    .map_err(sc_cli::Error::Input)?;
                match config.network.network_backend {
                    sc_network::config::NetworkBackendType::Libp2p => {
                        service::new_full::<sc_network::NetworkWorker<_, _>>(config)
                            .map_err(sc_cli::Error::Service)
                    }
                    sc_network::config::NetworkBackendType::Litep2p => {
                        service::new_full::<sc_network::Litep2pNetworkBackend>(config)
                            .map_err(sc_cli::Error::Service)
                    }
                }
            })
        }
    }
}
