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
    /// Issue #253: the benchmarking subcommand (frame-benchmarking-cli,
    /// carried by the metacrate's "node" feature). It drives a runtime
    /// blob through the CLI's `--runtime <blob>` option -- the benchmarking
    /// WASM is built separately (`cargo build -p openinfra-runtime --features
    /// runtime-benchmarks`; see the node Cargo.toml comment for why the
    /// node itself carries no runtime-benchmarks feature). Only the
    /// `pallet` sub-command is wired -- the CI benchmarking job runs
    /// `benchmark pallet`; the overhead/block/machine/extrinsic variants
    /// need inherent-data builders this development node does not provide.
    /// `#[command(subcommand)]`: BenchmarkCmd is itself a subcommand enum
    /// (Pallet/Storage/Overhead/Block/Machine/Extrinsic); without the
    /// attribute clap's derive treats the payload as flattened arguments
    /// (`BenchmarkCmd: clap::Args` -- the bound the first CI run of PR
    /// #275 reported missing; the polkadot-cli declares it the same way).
    // Boxed: clippy::large_enum_variant -- BenchmarkCmd is 680 bytes vs
    // 240 for the next-largest variant (Key). clap implements Subcommand
    // and FromArgMatches for Box<T> transparently (delegating to T), so
    // CLI parsing and help output are unchanged; command.rs derefs the
    // one use site.
    #[command(subcommand)]
    Benchmark(Box<polkadot_sdk::frame_benchmarking_cli::BenchmarkCmd>),
}
