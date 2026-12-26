//! Base template snapshot creation, lookup, and updates for `msb agent`.

use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use microsandbox::snapshot::{Checkpoint, Snapshot};
use microsandbox_network::policy::{NetworkPolicy, NetworkProfile};

use crate::commands::common;
use crate::ui;

use super::profile::{AgentKind, BASE_IMAGE, DEFAULT_ROOT_DISK_MIB, TEMPLATE_MEMORY_MIB};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Arguments for `msb agent update`.
#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Agent profile whose cached template snapshot should be rebuilt.
    #[arg(value_enum)]
    pub agent: AgentKind,

    /// Suppress progress output.
    #[arg(short, long)]
    pub quiet: bool,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Rebuild the cached base template snapshot for an agent profile.
pub async fn run_update(args: UpdateArgs) -> anyhow::Result<()> {
    let checkpoint = build_template(args.agent, args.quiet).await?;
    ui::success(
        "Updated template",
        &format!("{} ({})", args.agent, checkpoint.group().unwrap_or("-")),
    );
    Ok(())
}

/// Return the newest usable template checkpoint for `agent`, building one if absent.
pub async fn ensure_template(agent: AgentKind, quiet: bool) -> anyhow::Result<Checkpoint> {
    if let Some(checkpoint) = find_latest_template(agent).await? {
        return Ok(checkpoint);
    }
    build_template(agent, quiet).await
}

/// Build a fresh base template snapshot for `agent` from a mountless temporary sandbox.
pub async fn build_template(agent: AgentKind, quiet: bool) -> anyhow::Result<Checkpoint> {
    let context = common::selected_context()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let builder_name = format!("msb-agent-tpl-{}-{}", agent.as_str(), now.as_millis());
    let group_name = format!("{}{}", agent.template_group_prefix(), now.as_secs());

    let previous_groups = list_agent_template_groups(agent).await?;

    if !quiet {
        ui::notice("Preparing template", &format!("{agent} (first run only)"));
    }

    let (mut progress, task) = context
        .sandboxes()
        .builder(&builder_name)
        .image(BASE_IMAGE)
        .cpus(agent.default_cpus())
        .memory(TEMPLATE_MEMORY_MIB)
        .root_disk(DEFAULT_ROOT_DISK_MIB)
        .network(|n| n.policy(NetworkPolicy::from_profiles([NetworkProfile::Public])))
        .create_with_progress()?;

    let mut display = if quiet {
        ui::PullProgressDisplay::quiet(BASE_IMAGE)
    } else {
        ui::PullProgressDisplay::new(BASE_IMAGE)
    };
    while let Some(event) = progress.recv().await {
        display.handle_creation_event(event);
    }
    display.finish();

    let sandbox = match task.await {
        Ok(Ok(sandbox)) => sandbox,
        Ok(Err(error)) => {
            return Err(anyhow::anyhow!(
                "failed to create template builder sandbox for `{agent}`: {error}"
            ));
        }
        Err(error) => return Err(anyhow::anyhow!("template create task panicked: {error}")),
    };

    let install_script = agent.install_script();
    let spinner = if quiet {
        ui::Spinner::quiet()
    } else {
        ui::Spinner::start("Installing", agent.as_str())
    };
    let install_result = sandbox
        .exec_with("/bin/sh", |e| {
            e.args(["-lc", &install_script]).stdin_bytes(Vec::new())
        })
        .await;

    let output = match install_result {
        Ok(output) => output,
        Err(error) => {
            spinner.finish_clear();
            cleanup_builder_sandbox(&sandbox, &builder_name).await;
            return Err(anyhow::anyhow!("failed to install `{agent}`: {error}"));
        }
    };

    if output.status().code != 0 {
        spinner.finish_clear();
        let stderr = output.stderr().unwrap_or_default();
        let stdout = output.stdout().unwrap_or_default();
        cleanup_builder_sandbox(&sandbox, &builder_name).await;
        anyhow::bail!(
            "installer for `{agent}` exited with code {}\n{stdout}{stderr}",
            output.status().code
        );
    }
    spinner.finish_success("Installed");

    if let Err(error) = sandbox.stop().await {
        cleanup_builder_sandbox(&sandbox, &builder_name).await;
        return Err(anyhow::anyhow!(
            "failed to stop template builder sandbox for `{agent}`: {error}"
        ));
    }

    let handle = match common::sandbox_record(&builder_name).await {
        Ok(handle) => handle,
        Err(error) => {
            let _ = context.sandboxes().remove(&builder_name).await;
            return Err(anyhow::anyhow!(
                "failed to load template builder sandbox `{builder_name}`: {error}"
            ));
        }
    };

    let snap_spinner = if quiet {
        ui::Spinner::quiet()
    } else {
        ui::Spinner::start("Snapshotting", &group_name)
    };
    let created = match handle
        .snapshot_with(&group_name, |o| o.initial_checkpoint("ready"))
        .await
    {
        Ok(created) => {
            snap_spinner.finish_success("Cached template");
            created
        }
        Err(error) => {
            snap_spinner.finish_clear();
            let _ = context.sandboxes().remove(&builder_name).await;
            return Err(anyhow::anyhow!(
                "failed to snapshot template for `{agent}`: {error}"
            ));
        }
    };

    let _ = context.sandboxes().remove(&builder_name).await;

    // Best-effort cleanup of older template groups; existing sandboxes may still reference them.
    for old_group in previous_groups {
        if old_group.name() != group_name {
            let _ = old_group.remove().await;
        }
    }

    Ok(created.checkpoint)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

async fn find_latest_template(agent: AgentKind) -> anyhow::Result<Option<Checkpoint>> {
    let mut groups = list_agent_template_groups(agent).await?;
    groups.sort_by(|a, b| b.name().cmp(a.name()));

    for group in groups {
        if let Some(checkpoint) = group.head().await? {
            return Ok(Some(checkpoint));
        }
    }
    Ok(None)
}

async fn list_agent_template_groups(agent: AgentKind) -> anyhow::Result<Vec<Snapshot>> {
    let prefix = agent.template_group_prefix();
    let groups = common::selected_context()?.snapshots().list().await?;
    Ok(groups
        .into_iter()
        .filter(|group| group.name().starts_with(&prefix))
        .collect())
}

async fn cleanup_builder_sandbox(sandbox: &microsandbox::sandbox::Sandbox, name: &str) {
    let _ = sandbox.stop().await;
    if let Ok(context) = common::selected_context() {
        let _ = context.sandboxes().remove(name).await;
    }
}
