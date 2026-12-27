//! Base template snapshot creation, lookup, and updates for `msb agent`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Args;
use microsandbox::sandbox::Sandbox;
use microsandbox::sandbox::exec::ExecEvent;
use microsandbox::snapshot::{Checkpoint, Snapshot};
use microsandbox_network::policy::{NetworkPolicy, NetworkProfile};

use crate::commands::common;
use crate::ui;

use super::profile::{AgentKind, BASE_IMAGE, DEFAULT_ROOT_DISK_MIB, TEMPLATE_MEMORY_MIB};
use super::state::{self, HostLockGuard, ShutdownSignal};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CLEANUP_KILL_TIMEOUT: Duration = Duration::from_secs(2);
const CLEANUP_REMOVE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_INSTALL_OUTPUT_BYTES: usize = 64 * 1024;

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

/// A template checkpoint paired with the host lock keeping it safe from concurrent `update`.
#[derive(Debug)]
pub struct TemplateLease {
    /// Snapshot checkpoint to restore from.
    pub checkpoint: Checkpoint,

    /// Shared (cached) or exclusive (newly built) template lock held during sandbox creation.
    _lock: HostLockGuard,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Rebuild the cached base template snapshot for an agent profile.
pub async fn run_update(args: UpdateArgs) -> anyhow::Result<()> {
    let shutdown = ShutdownSignal::install();
    match build_template(args.agent, args.quiet, &shutdown).await {
        Ok(checkpoint) => {
            ui::success(
                "Updated template",
                &format!("{} ({})", args.agent, checkpoint.group().unwrap_or("-")),
            );
            Ok(())
        }
        Err(error) if state::is_interrupted(&error) => {
            if !args.quiet {
                eprintln!("Interrupted.");
            }
            std::process::exit(130);
        }
        Err(error) => Err(error),
    }
}

/// Return the newest usable template checkpoint for `agent`, building one if absent.
///
/// Serializes first-time template builds per agent kind using a host lock under `$MSB_HOME/agents/`
/// and re-checks for a cached template after acquiring the exclusive lock so concurrent first
/// launches never install twice or collide on group names. Holds a shared lock for the lifetime
/// of the returned [`TemplateLease`] so `msb agent update` cannot delete the template while a
/// launch is restoring from it.
pub async fn ensure_template(
    agent: AgentKind,
    quiet: bool,
    shutdown: &ShutdownSignal,
) -> anyhow::Result<TemplateLease> {
    shutdown.check_cancelled()?;
    let lock_path = resolve_template_lock_path(agent)?;
    let mut announced_wait = false;

    let shared = match HostLockGuard::try_acquire_shared(lock_path.clone()).await? {
        Some(guard) => guard,
        None => {
            if !quiet {
                ui::notice(
                    "Waiting",
                    &format!("for another launch to finish preparing `{agent}`"),
                );
                announced_wait = true;
            }
            state::race_cancel(shutdown, HostLockGuard::acquire_shared(lock_path.clone())).await?
        }
    };
    if let Some(checkpoint) = state::race_cancel(shutdown, find_latest_template(agent)).await? {
        return Ok(TemplateLease {
            checkpoint,
            _lock: shared,
        });
    }
    drop(shared);

    let exclusive = match HostLockGuard::try_acquire_exclusive(lock_path.clone()).await? {
        Some(guard) => guard,
        None => {
            if !quiet && !announced_wait {
                ui::notice(
                    "Waiting",
                    &format!("for another launch to finish preparing `{agent}`"),
                );
            }
            state::race_cancel(shutdown, HostLockGuard::acquire_exclusive(lock_path)).await?
        }
    };
    if let Some(checkpoint) = state::race_cancel(shutdown, find_latest_template(agent)).await? {
        return Ok(TemplateLease {
            checkpoint,
            _lock: exclusive,
        });
    }

    let checkpoint = build_template_locked(agent, quiet, shutdown).await?;
    Ok(TemplateLease {
        checkpoint,
        _lock: exclusive,
    })
}

/// Build a fresh base template snapshot for `agent` under the per-agent exclusive template lock.
pub async fn build_template(
    agent: AgentKind,
    quiet: bool,
    shutdown: &ShutdownSignal,
) -> anyhow::Result<Checkpoint> {
    shutdown.check_cancelled()?;
    let lock_path = resolve_template_lock_path(agent)?;
    let _exclusive = match HostLockGuard::try_acquire_exclusive(lock_path.clone()).await? {
        Some(guard) => guard,
        None => {
            if !quiet {
                ui::notice(
                    "Waiting",
                    &format!("for another launch to finish preparing `{agent}`"),
                );
            }
            state::race_cancel(shutdown, HostLockGuard::acquire_exclusive(lock_path)).await?
        }
    };
    build_template_locked(agent, quiet, shutdown).await
}

/// Build a fresh base template snapshot for `agent` from a mountless temporary sandbox.
///
/// Callers must hold the exclusive per-agent template lock. On Ctrl-C, kills and removes the
/// temporary builder sandbox and any partial snapshot group before returning `Interrupted`.
async fn build_template_locked(
    agent: AgentKind,
    quiet: bool,
    shutdown: &ShutdownSignal,
) -> anyhow::Result<Checkpoint> {
    shutdown.check_cancelled()?;
    let context = common::selected_context()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let builder_name = format!(
        "msb-agent-tpl-{}-{}-{}",
        agent.as_str(),
        now.as_millis(),
        std::process::id()
    );
    let prefix = agent.template_group_prefix();
    let previous_groups = state::race_cancel(shutdown, list_agent_template_groups(agent)).await?;
    let previous_names: Vec<&str> = previous_groups.iter().map(Snapshot::name).collect();
    let group_ts = next_template_timestamp(now.as_secs(), &previous_names, &prefix);
    let group_name = format!("{prefix}{group_ts}");

    if !quiet {
        ui::notice("Preparing template", &format!("{agent} (first run only)"));
    }

    let (mut progress, mut task) = context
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
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                display.finish();
                task.abort();
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut task).await;
                cleanup_builder_by_name(&builder_name).await;
                return Err(state::interrupted_error());
            }
            event = progress.recv() => match event {
                Some(event) => display.handle_creation_event(event),
                None => break,
            }
        }
    }
    display.finish();

    let task_result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => {
            task.abort();
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut task).await;
            cleanup_builder_by_name(&builder_name).await;
            return Err(state::interrupted_error());
        }
        res = &mut task => res,
    };

    let sandbox = match task_result {
        Ok(Ok(sandbox)) => sandbox,
        Ok(Err(error)) => {
            cleanup_builder_by_name(&builder_name).await;
            return Err(anyhow::anyhow!(
                "failed to create template builder sandbox for `{agent}`: {error}"
            ));
        }
        Err(error) => {
            cleanup_builder_by_name(&builder_name).await;
            return Err(anyhow::anyhow!("template create task panicked: {error}"));
        }
    };

    let install_script = agent.install_script();
    let spinner = if quiet {
        ui::Spinner::quiet()
    } else {
        ui::Spinner::start("Installing", agent.as_str())
    };
    let install_result = run_install_stream(&sandbox, &install_script, shutdown).await;

    let (exit_code, stdout, stderr) = match install_result {
        Ok(output) => output,
        Err(error) => {
            spinner.finish_clear();
            cleanup_builder_sandbox(&sandbox, &builder_name).await;
            if state::is_interrupted(&error) {
                return Err(error);
            }
            return Err(anyhow::anyhow!("failed to install `{agent}`: {error}"));
        }
    };

    if exit_code != 0 {
        spinner.finish_clear();
        cleanup_builder_sandbox(&sandbox, &builder_name).await;
        anyhow::bail!("installer for `{agent}` exited with code {exit_code}\n{stdout}{stderr}");
    }
    spinner.finish_success("Installed");

    let stop_result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => Err(state::interrupted_error()),
        res = sandbox.stop() => res.map_err(anyhow::Error::from),
    };
    if let Err(error) = stop_result {
        cleanup_builder_sandbox(&sandbox, &builder_name).await;
        if state::is_interrupted(&error) {
            return Err(error);
        }
        return Err(anyhow::anyhow!(
            "failed to stop template builder sandbox for `{agent}`: {error}"
        ));
    }

    let handle = match state::race_cancel(shutdown, async {
        common::sandbox_record(&builder_name)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    {
        Ok(handle) => handle,
        Err(error) => {
            cleanup_builder_by_name(&builder_name).await;
            if state::is_interrupted(&error) {
                return Err(error);
            }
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
    let snap_result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => Err(state::interrupted_error()),
        res = handle.snapshot_with(&group_name, |o| o.initial_checkpoint("ready")) => {
            res.map_err(anyhow::Error::from)
        }
    };
    let created = match snap_result {
        Ok(created) if !shutdown.is_triggered() => {
            snap_spinner.finish_success("Cached template");
            created
        }
        Ok(_) => {
            snap_spinner.finish_clear();
            remove_snapshot_group_by_name(&group_name).await;
            cleanup_builder_by_name(&builder_name).await;
            return Err(state::interrupted_error());
        }
        Err(error) => {
            snap_spinner.finish_clear();
            remove_snapshot_group_by_name(&group_name).await;
            cleanup_builder_by_name(&builder_name).await;
            if state::is_interrupted(&error) {
                return Err(error);
            }
            return Err(anyhow::anyhow!(
                "failed to snapshot template for `{agent}`: {error}"
            ));
        }
    };

    cleanup_builder_by_name(&builder_name).await;

    // Best-effort cleanup of older template groups; existing sandboxes may still reference them.
    if !shutdown.is_triggered() {
        for old_group in previous_groups {
            if old_group.name() != group_name {
                let _ = old_group.remove().await;
            }
        }
    }

    Ok(created.checkpoint)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

async fn run_install_stream(
    sandbox: &Sandbox,
    install_script: &str,
    shutdown: &ShutdownSignal,
) -> anyhow::Result<(i32, String, String)> {
    let mut handle = state::race_cancel(shutdown, async {
        sandbox
            .exec_stream_with("/bin/sh", |e| {
                e.args(["-lc", install_script]).stdin_bytes(Vec::new())
            })
            .await
            .map_err(anyhow::Error::from)
    })
    .await?;

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    let code = loop {
        let event = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                let _ = tokio::time::timeout(Duration::from_secs(1), handle.kill()).await;
                return Err(state::interrupted_error());
            }
            ev = handle.recv() => ev,
        };

        let Some(event) = event else {
            anyhow::bail!("installer exec ended without an exit event");
        };

        match event {
            ExecEvent::Stdout(chunk) => append_capped(&mut stdout_buf, &chunk),
            ExecEvent::Stderr(chunk) => append_capped(&mut stderr_buf, &chunk),
            ExecEvent::Exited { code } => break code,
            ExecEvent::Failed(payload) => {
                return Err(microsandbox::MicrosandboxError::ExecFailed(payload).into());
            }
            ExecEvent::StdinError(_) | ExecEvent::Started { .. } => {}
        }
    };

    Ok((
        code,
        String::from_utf8_lossy(&stdout_buf).into_owned(),
        String::from_utf8_lossy(&stderr_buf).into_owned(),
    ))
}

fn append_capped(buf: &mut Vec<u8>, chunk: &[u8]) {
    if buf.len() >= MAX_INSTALL_OUTPUT_BYTES {
        return;
    }
    let take = chunk.len().min(MAX_INSTALL_OUTPUT_BYTES - buf.len());
    buf.extend_from_slice(&chunk[..take]);
}

fn resolve_template_lock_path(agent: AgentKind) -> anyhow::Result<std::path::PathBuf> {
    let context = common::selected_context()?;
    let local = context
        .as_local()
        .ok_or_else(|| anyhow::anyhow!("`msb agent` requires the local backend"))?;
    Ok(state::template_lock_path(&state::agents_dir(local), agent))
}

fn parse_template_timestamp(group_name: &str, prefix: &str) -> Option<u64> {
    group_name.strip_prefix(prefix)?.parse::<u64>().ok()
}

fn next_template_timestamp(now_secs: u64, existing_groups: &[&str], prefix: &str) -> u64 {
    let max_existing = existing_groups
        .iter()
        .filter_map(|name| parse_template_timestamp(name, prefix))
        .max();
    match max_existing {
        Some(max_ts) => now_secs.max(max_ts.saturating_add(1)),
        None => now_secs,
    }
}

async fn find_latest_template(agent: AgentKind) -> anyhow::Result<Option<Checkpoint>> {
    let prefix = agent.template_group_prefix();
    let mut groups = list_agent_template_groups(agent).await?;
    groups.sort_by(|a, b| {
        let key_a = (parse_template_timestamp(a.name(), &prefix), a.name());
        let key_b = (parse_template_timestamp(b.name(), &prefix), b.name());
        key_b.cmp(&key_a)
    });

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

async fn remove_snapshot_group_by_name(group_name: &str) {
    let Ok(context) = common::selected_context() else {
        return;
    };
    let _ = tokio::time::timeout(CLEANUP_REMOVE_TIMEOUT, async {
        if let Ok(groups) = context.snapshots().list().await {
            for group in groups {
                if group.name() == group_name {
                    let _ = group.remove().await;
                }
            }
        }
    })
    .await;
}

async fn cleanup_builder_sandbox(sandbox: &Sandbox, name: &str) {
    let _ = sandbox.kill_with_timeout(CLEANUP_KILL_TIMEOUT).await;
    cleanup_builder_by_name(name).await;
}

async fn cleanup_builder_by_name(name: &str) {
    if let Ok(handle) = common::sandbox_record(name).await {
        let _ = handle.kill_with_timeout(CLEANUP_KILL_TIMEOUT).await;
    }
    if let Ok(context) = common::selected_context() {
        let _ =
            tokio::time::timeout(CLEANUP_REMOVE_TIMEOUT, context.sandboxes().remove(name)).await;
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_timestamp_is_strictly_monotonic_within_same_second() {
        let prefix = "msb-agent-base-shell-";
        assert_eq!(
            parse_template_timestamp("msb-agent-base-shell-1700", prefix),
            Some(1700)
        );
        assert_eq!(
            parse_template_timestamp("msb-agent-base-shell-legacy", prefix),
            None
        );

        assert_eq!(next_template_timestamp(1700, &[], prefix), 1700);
        assert_eq!(
            next_template_timestamp(1700, &["msb-agent-base-shell-1700"], prefix),
            1701
        );
        assert_eq!(
            next_template_timestamp(
                1700,
                &["msb-agent-base-shell-1700", "msb-agent-base-shell-1705"],
                prefix,
            ),
            1706
        );
        assert_eq!(
            next_template_timestamp(1800, &["msb-agent-base-shell-1705"], prefix),
            1800
        );
    }
}
