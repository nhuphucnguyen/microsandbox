//! `msb agent` command — opinionated microVM launcher for AI coding agents.

use clap::{Args, Subcommand};

use crate::commands::common;

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub mod auth;
pub mod discuss;
pub mod lifecycle;
pub mod prepare;
pub mod profile;
pub mod run;
pub mod send;
pub mod state;
pub mod workspace;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Launch and manage isolated microVM sandboxes for AI coding agents.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct AgentArgs {
    /// Agent subcommand (`run`, `send`, `discuss`, `login`, `logout`, `status`, `ls`, `stop`, `rm`, `update`).
    #[command(subcommand)]
    pub command: Option<AgentCommands>,

    /// Shorthand launch arguments (`msb agent <agent[:name]> [WORKSPACE] [EXTRA...] [-- ARGS]`).
    #[command(flatten)]
    pub run: AgentRunArgs,
}

/// Subcommands under `msb agent`.
#[derive(Debug, Subcommand)]
pub enum AgentCommands {
    /// Launch or re-attach an agent sandbox for a workspace.
    Run(AgentRunArgs),

    /// Send one synchronous message to an agent sandbox and print its reply.
    Send(send::SendArgs),

    /// Run a bounded multi-round discussion between two agent sandboxes.
    Discuss(discuss::DiscussArgs),

    /// Store a provider credential in the host secret store.
    Login(auth::LoginArgs),

    /// Remove a stored provider credential from the host secret store.
    Logout(auth::LogoutArgs),

    /// Show which provider credentials are stored on the host (never prints values).
    Status(auth::StatusArgs),

    /// List agent-managed sandboxes across all projects (current folder first).
    #[command(visible_alias = "list")]
    Ls(lifecycle::LsArgs),

    /// Stop agent-managed sandboxes (defaults to the current directory).
    Stop(lifecycle::StopArgs),

    /// Remove agent-managed sandboxes (defaults to the current directory).
    #[command(visible_alias = "remove")]
    Rm(lifecycle::RmArgs),

    /// Rebuild an agent's cached template snapshot.
    Update(prepare::UpdateArgs),
}

/// Arguments for launching or re-attaching an agent sandbox.
#[derive(Debug, Default, Args)]
pub struct AgentRunArgs {
    /// Agent address (`claude`, `opencode`, `agy`/`antigravity`, `shell`, optionally `:name`).
    #[arg(value_name = "AGENT[:NAME]")]
    pub agent: Option<profile::AgentAddress>,

    /// Workspace directory followed by optional extra mounts (`PATH` or `PATH[:ro|:rw]`).
    #[arg(value_name = "PATH")]
    pub paths: Vec<String>,

    /// Explicit sandbox name (cannot be combined with an address alias).
    #[arg(short = 'n', long)]
    pub name: Option<String>,

    /// Mount the primary workspace read-only.
    #[arg(long)]
    pub read_only: bool,

    /// Number of virtual CPUs to allocate (defaults to agent profile).
    #[arg(short = 'c', long)]
    pub cpus: Option<u8>,

    /// Amount of memory to allocate (e.g. 2G, 4G; defaults to agent profile).
    #[arg(short, long)]
    pub memory: Option<String>,

    /// Stop the detached sandbox after this much inactivity (default: 30m).
    #[arg(long)]
    pub idle_timeout: Option<String>,

    /// Pass the agent's auto-approve flag (`--dangerously-skip-permissions`).
    #[arg(long)]
    pub yolo: bool,

    /// Destroy and recreate the existing sandbox (deletes in-guest conversations and logins).
    #[arg(long)]
    pub fresh: bool,

    /// Confirm destructive actions (such as `--fresh`) without prompting.
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Mount the workspace at its exact host absolute path instead of `/workspace` (Unix only).
    #[arg(long)]
    pub mirror_path: bool,

    /// Bind the stored `github` credential (`GH_TOKEN` and `GITHUB_TOKEN`) for GitHub API access.
    #[arg(long)]
    pub github: bool,

    /// Suppress progress output.
    #[arg(short, long)]
    pub quiet: bool,

    /// Arguments forwarded directly to the agent after `--`.
    #[arg(last = true)]
    pub args: Vec<String>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return whether this `msb agent` invocation manages only host credentials and needs no backend.
pub fn is_backend_independent(args: &AgentArgs) -> bool {
    matches!(
        args.command,
        Some(AgentCommands::Login(_) | AgentCommands::Logout(_) | AgentCommands::Status(_))
    )
}

/// Return whether this `msb agent` invocation creates or modifies local catalog state.
pub fn requires_current_catalog(args: &AgentArgs) -> bool {
    matches!(
        args.command,
        None | Some(
            AgentCommands::Run(_)
                | AgentCommands::Send(_)
                | AgentCommands::Discuss(_)
                | AgentCommands::Update(_)
        )
    )
}

/// Execute the `msb agent` command.
pub async fn run(args: AgentArgs) -> anyhow::Result<()> {
    match args.command {
        Some(AgentCommands::Login(login_args)) => auth::run_login(login_args),
        Some(AgentCommands::Logout(logout_args)) => auth::run_logout(logout_args),
        Some(AgentCommands::Status(status_args)) => auth::run_status(status_args),
        Some(AgentCommands::Run(run_args)) => {
            ensure_local_context()?;
            run::run(run_args).await
        }
        Some(AgentCommands::Send(send_args)) => {
            ensure_local_context()?;
            send::run_send(send_args).await
        }
        Some(AgentCommands::Discuss(discuss_args)) => {
            ensure_local_context()?;
            discuss::run_discuss(discuss_args).await
        }
        Some(AgentCommands::Ls(ls_args)) => {
            ensure_local_context()?;
            lifecycle::run_ls(ls_args).await
        }
        Some(AgentCommands::Stop(stop_args)) => {
            ensure_local_context()?;
            lifecycle::run_stop(stop_args).await
        }
        Some(AgentCommands::Rm(rm_args)) => {
            ensure_local_context()?;
            lifecycle::run_rm(rm_args).await
        }
        Some(AgentCommands::Update(update_args)) => {
            ensure_local_context()?;
            prepare::run_update(update_args).await
        }
        None => {
            if args.run.agent.is_none() {
                anyhow::bail!(
                    "missing agent or subcommand; run `msb agent --help` for usage (e.g. `msb agent claude`)"
                );
            }
            ensure_local_context()?;
            run::run(args.run).await
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn ensure_local_context() -> anyhow::Result<()> {
    let context = common::selected_context()?;
    if context.as_local().is_none() {
        anyhow::bail!(
            "`msb agent` supports only the local backend in this version; switch to local with `MSB_BACKEND=local` or `msb context reset`"
        );
    }
    Ok(())
}
