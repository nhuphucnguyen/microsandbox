//! `msb agent ls|stop|rm` — lifecycle commands scoped to agent-managed sandboxes.

use clap::Args;
use microsandbox::sandbox::{SandboxRecord, SandboxStatus};

use crate::commands::{self, common};
use crate::ui::{self, OutputFormat};

use super::run::is_agent_managed;
use super::workspace::{
    LABEL_KIND, LABEL_MANAGED, LABEL_MANAGED_VALUE, LABEL_WORKSPACE_HASH, LABEL_WORKSPACE_NAME,
    ResolvedWorkspace,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Arguments for `msb agent ls`.
#[derive(Debug, Args)]
pub struct LsArgs {
    /// List agent sandboxes across all directories instead of only the current directory.
    #[arg(short = 'a', long)]
    pub all: bool,

    /// Output format (json).
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub format: Option<OutputFormat>,
}

/// Arguments for `msb agent stop`.
#[derive(Debug, Args)]
pub struct StopArgs {
    /// Stop only the named agent-managed sandbox.
    #[arg(short = 'n', long, conflicts_with = "all")]
    pub name: Option<String>,

    /// Stop all agent-managed sandboxes across all directories.
    #[arg(short = 'a', long, conflicts_with = "name")]
    pub all: bool,

    /// Suppress progress output.
    #[arg(short, long)]
    pub quiet: bool,
}

/// Arguments for `msb agent rm`.
#[derive(Debug, Args)]
pub struct RmArgs {
    /// Remove only the named agent-managed sandbox.
    #[arg(short = 'n', long, conflicts_with = "all")]
    pub name: Option<String>,

    /// Remove all agent-managed sandboxes across all directories.
    #[arg(short = 'a', long, conflicts_with = "name")]
    pub all: bool,

    /// Force-kill running sandboxes before removing them.
    #[arg(short, long)]
    pub force: bool,

    /// Suppress progress output.
    #[arg(short, long)]
    pub quiet: bool,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// List agent-managed sandboxes (current directory by default).
pub async fn run_ls(args: LsArgs) -> anyhow::Result<()> {
    let sandboxes = list_managed_sandboxes(args.all).await?;

    if args.format == Some(OutputFormat::Json) {
        let entries: Vec<serde_json::Value> = sandboxes
            .iter()
            .map(|handle| {
                let (agent, workspace) = extract_agent_metadata(handle);
                serde_json::json!({
                    "name": handle.name(),
                    "agent": agent,
                    "workspace": workspace,
                    "status": format!("{:?}", handle.status_snapshot()),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    if sandboxes.is_empty() {
        eprintln!("No agent sandboxes found.");
        return Ok(());
    }

    let mut table = ui::Table::new(&["NAME", "AGENT", "WORKSPACE", "STATUS"]);
    for handle in &sandboxes {
        let (agent, workspace) = extract_agent_metadata(handle);
        let status = format!("{:?}", handle.status_snapshot());
        table.add_row(vec![
            handle.name().to_string(),
            agent,
            workspace,
            ui::format_status(&status),
        ]);
    }
    table.print();
    Ok(())
}

/// Stop agent-managed sandboxes.
pub async fn run_stop(args: StopArgs) -> anyhow::Result<()> {
    let targets = resolve_targets(args.name.as_deref(), args.all).await?;
    if targets.is_empty() {
        if !args.quiet {
            ui::notice("Agent stop", "no matching agent sandboxes found");
        }
        return Ok(());
    }

    let mut failed = false;
    for handle in targets {
        let name = handle.name().to_string();
        let spinner = if args.quiet {
            ui::Spinner::quiet()
        } else {
            ui::Spinner::start("Stopping", &name)
        };
        match handle.stop().await {
            Ok(()) => spinner.finish_success("Stopped"),
            Err(error) => {
                spinner.finish_clear();
                if !args.quiet {
                    ui::error(&format!("failed to stop `{name}`: {error}"));
                }
                failed = true;
            }
        }
    }

    commands::finish_stopped_memory_cleanup().await;
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

/// Remove agent-managed sandboxes.
pub async fn run_rm(args: RmArgs) -> anyhow::Result<()> {
    let targets = resolve_targets(args.name.as_deref(), args.all).await?;
    if targets.is_empty() {
        if !args.quiet {
            ui::notice("Agent remove", "no matching agent sandboxes found");
        }
        return Ok(());
    }

    let context = common::selected_context()?;
    let mut failed = false;
    for handle in targets {
        let name = handle.name().to_string();
        let running = matches!(
            handle.status_snapshot(),
            SandboxStatus::Running | SandboxStatus::Draining | SandboxStatus::Starting
        );
        if running {
            let stop_result = if args.force {
                handle.kill().await
            } else {
                handle.stop().await
            };
            if let Err(error) = stop_result {
                if !args.quiet {
                    ui::error(&format!("failed to stop `{name}` before removal: {error}"));
                }
                failed = true;
                continue;
            }
        }

        let spinner = if args.quiet {
            ui::Spinner::quiet()
        } else {
            ui::Spinner::start("Removing", &name)
        };
        match context.sandboxes().remove(&name).await {
            Ok(()) => spinner.finish_success("Removed"),
            Err(error) => {
                spinner.finish_clear();
                if !args.quiet {
                    ui::error(&format!("failed to remove `{name}`: {error}"));
                }
                failed = true;
            }
        }
    }

    commands::finish_stopped_memory_cleanup().await;
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

async fn list_managed_sandboxes(all: bool) -> anyhow::Result<Vec<SandboxRecord>> {
    let mut selectors = vec![format!("{LABEL_MANAGED}={LABEL_MANAGED_VALUE}")];
    if !all {
        let hash = ResolvedWorkspace::hash_for_dir(&std::env::current_dir()?)?;
        selectors.push(format!("{LABEL_WORKSPACE_HASH}={hash}"));
    }
    common::list_sandboxes(&selectors).await
}

async fn resolve_targets(name: Option<&str>, all: bool) -> anyhow::Result<Vec<SandboxRecord>> {
    if let Some(name) = name {
        let handle = common::sandbox_record(name).await?;
        if !is_agent_managed(&handle) {
            anyhow::bail!(
                "refusing to modify `{name}` because it is not managed by `msb agent` (use `msb stop`/`msb rm` instead)"
            );
        }
        return Ok(vec![handle]);
    }
    list_managed_sandboxes(all).await
}

fn extract_agent_metadata(handle: &SandboxRecord) -> (String, String) {
    let Ok(config) = handle.config() else {
        return ("-".to_string(), "-".to_string());
    };
    let agent = config
        .spec
        .labels
        .get(LABEL_KIND)
        .cloned()
        .unwrap_or_else(|| "-".to_string());
    let workspace = config
        .spec
        .labels
        .get(LABEL_WORKSPACE_NAME)
        .cloned()
        .unwrap_or_else(|| "-".to_string());
    (agent, workspace)
}
