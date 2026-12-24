//! `agent-operator`: ADR-036 §1, run by hand on the provider's machine to take
//! the provider's bond back and then collect it. It reads the same config file
//! as the Agent, so it signs with the same identity key.
//!
//! The provider's Agent keeps running while you use this tool, and it keeps
//! serving the leases it holds until they are over. If the Agent and this tool
//! sign at the same moment, the chain accepts only one of the two calls. No money
//! is lost: run the command again if it reports a refused call. The tool reads
//! the finalized record before and after each step, so a refused or lost call
//! shows as the record not changing.

use std::path::{Path, PathBuf};

use agent_chain::submit::SubmitTiming;
use agent_core::identity::{Ed25519IdentityManager, IdentityManager};
use agent_core::AgentConfig;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

/// The largest config file the tool reads, in bytes.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

#[derive(Parser)]
#[command(
    name = "agent-operator",
    about = "Take the provider's bond back (ADR-036 §1). Run by hand; the Agent never runs it."
)]
struct Cli {
    /// The Agent's config file: the same file the Agent reads.
    #[arg(long, default_value = "config.yaml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Starts taking the bond back. The provider gets no new lease from the
    /// moment the chain accepts the call. Asks for confirmation unless --yes.
    Unbond {
        /// Skip the confirmation question.
        #[arg(long)]
        yes: bool,
    },
    /// Collects a bond whose unbonding period has passed, and removes the record.
    WithdrawBond {
        /// Skip the confirmation question.
        #[arg(long)]
        yes: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match cli.command {
        Command::Unbond { yes } => handle_unbond(&cli.config, yes).await,
        Command::WithdrawBond { yes } => handle_withdraw_bond(&cli.config, yes).await,
    }
}

fn load_config(path: &Path) -> Result<AgentConfig> {
    let contents = agent_core::trusted_file::read_trusted(path, MAX_CONFIG_BYTES)
        .with_context(|| format!("could not read the config file {}", path.display()))?;
    serde_yaml::from_str(&contents).context("the config file is not valid")
}

/// The identity key and the account it acts for. A rotated-in key signs for
/// another account, so this tool refuses it: it signs only for the account's
/// original key.
async fn identity_and_account(config: &AgentConfig) -> Result<(Ed25519IdentityManager, [u8; 32])> {
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())
        .context("could not load the identity key")?;
    if identity.acts_for().await?.is_some() {
        anyhow::bail!(
            "this key was rotated in and signs for another account. This tool signs only with the \
             account's original key, so nothing was sent."
        );
    }
    let account = identity.account().await?;
    Ok((identity, account))
}

fn confirm(prompt: &str) -> Result<bool> {
    use std::io::{BufRead, Write};
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
}

/// ADR-036 §1: `agent-operator unbond`. Shows what leaves and when, asks for
/// confirmation, then starts the withdrawal and reports the block to collect from.
async fn handle_unbond(config_path: &Path, yes: bool) -> Result<()> {
    let config = load_config(config_path)?;
    let (identity, account) = identity_and_account(&config).await?;
    let verifier = agent_chain::build_verifier_any_mode(&config.chain).await?;
    let bond = agent_operator::read_bond_record(verifier.as_ref(), &account)
        .await
        .context("could not read the bond on chain")?;
    let stake = agent_operator::plan_request_unbond(bond.as_ref())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    println!("This starts taking back {stake} units of this provider's bond.");
    println!("What happens:");
    println!("  - the provider takes no new lease from the moment the chain accepts the call;");
    println!(
        "  - the leases it already holds keep running until they end: this call does not stop \
         them, and the Agent keeps serving them;"
    );
    println!("  - the Agent keeps running; you do not need to stop it to use this tool;");
    println!(
        "  - the stake stays reserved until the chain's unbonding period has passed; then \
         `agent-operator withdraw-bond` collects it."
    );
    if !yes && !confirm("Type yes to start taking the bond back: ")? {
        anyhow::bail!("not started: the answer was not yes");
    }
    let outcome = agent_operator::request_unbond_once(
        verifier.as_ref(),
        &identity,
        &account,
        &SubmitTiming::default(),
    )
    .await
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    println!(
        "The chain shows the bond leaving: {} units, collectable from block {}.",
        outcome.stake, outcome.available_at
    );
    Ok(())
}

/// ADR-036 §1: `agent-operator withdraw-bond`. Collects the stake once the
/// unbonding period has passed, and removes the bond record.
async fn handle_withdraw_bond(config_path: &Path, yes: bool) -> Result<()> {
    let config = load_config(config_path)?;
    let (identity, account) = identity_and_account(&config).await?;
    let verifier = agent_chain::build_verifier_any_mode(&config.chain).await?;
    let bond = agent_operator::read_bond_record(verifier.as_ref(), &account)
        .await
        .context("could not read the bond on chain")?;
    let head = verifier
        .finalized_head()
        .await
        .context("could not read the finalized head")?
        .number;
    let stake = agent_operator::plan_withdraw(bond.as_ref(), head)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    println!(
        "This collects {stake} units of the bond; they return to this account's free balance."
    );
    if !yes && !confirm("Type yes to collect the bond: ")? {
        anyhow::bail!("not collected: the answer was not yes");
    }
    let released = agent_operator::withdraw_unbonded_once(
        verifier.as_ref(),
        &identity,
        &account,
        &SubmitTiming::default(),
    )
    .await
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    println!("Collected {released} units. The bond record is gone from the chain.");
    Ok(())
}
