use polkadot_sdk::*;

#[derive(Debug, clap::Parser)]
pub struct Cli {
    #[command(subcommand)]
    pub subcommand: Option<Subcommand>,

    #[clap(flatten)]
    pub run: sc_cli::RunCmd,
}

#[derive(Debug, clap::Subcommand)]
pub enum Subcommand {
    #[command(subcommand)]
    Key(sc_cli::KeySubcommand),
    ExportChainSpec(sc_cli::ExportChainSpecCmd),
    CheckBlock(sc_cli::CheckBlockCmd),
    ExportBlocks(sc_cli::ExportBlocksCmd),
    ExportState(sc_cli::ExportStateCmd),
    ImportBlocks(sc_cli::ImportBlocksCmd),
    PurgeChain(sc_cli::PurgeChainCmd),
    Revert(sc_cli::RevertCmd),
    ChainInfo(sc_cli::ChainInfoCmd),
    /// Issue #253: the benchmarking subcommand (frame-benchmarking-cli),
    /// available in the `runtime-benchmarks` node build. Only the
    /// `pallet` sub-command is wired -- the CI benchmarking job runs
    /// `benchmark pallet` against the runtime's Benchmark API; the
    /// overhead/block/machine/extrinsic variants need inherent-data
    /// builders this development node does not provide.
    Benchmark(polkadot_sdk::frame_benchmarking_cli::BenchmarkCmd),
}
