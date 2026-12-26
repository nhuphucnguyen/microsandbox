//! `msb agent [run] <agent>` — create or re-attach a detached agent sandbox.

use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use microsandbox::sandbox::{
    ExecOptionsBuilder, HostPermissions, Sandbox, SandboxConfig, SandboxRecord, SandboxStatus,
    SecretSource, VolumeMount,
};
use microsandbox::{HostSecretStore, MicrosandboxError};
use microsandbox_network::policy::{NetworkPolicy, NetworkProfile};

use crate::commands::{common, exec};
use crate::ui;

use super::AgentRunArgs;
use super::prepare;
use super::profile::{
    AGENT_GID, AGENT_HOME, AGENT_UID, AGENT_USER, AgentKind, BoundSecret, ProviderKind,
    resolve_secrets_for_agent,
};
use super::workspace::{
    LABEL_KIND, LABEL_MANAGED, LABEL_MANAGED_VALUE, LABEL_WORKSPACE_HASH, LABEL_WORKSPACE_NAME,
    ResolvedWorkspace,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const DEFAULT_IDLE_TIMEOUT: &str = "30m";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Launch or re-attach an agent sandbox for the requested workspace.
pub async fn run(args: AgentRunArgs) -> anyhow::Result<()> {
    let agent = args.agent.ok_or_else(|| {
        anyhow::anyhow!("missing agent name; expected one of: claude, opencode, agy, shell")
    })?;
    let cwd = std::env::current_dir()?;
    let workspace = ResolvedWorkspace::resolve(&cwd, &args.paths, args.mirror_path)?;

    if workspace.is_linked_worktree && !args.quiet {
        ui::warn(
            "workspace `.git` is a file (linked git worktree); its gitdir lies outside the mounted folder, so git commands may fail inside the guest",
        );
    }

    let name = args
        .name
        .clone()
        .unwrap_or_else(|| workspace.default_sandbox_name(agent));
    let idle_timeout_raw = args.idle_timeout.as_deref().unwrap_or(DEFAULT_IDLE_TIMEOUT);
    let idle_timeout = Duration::from_secs(common::parse_duration_secs(idle_timeout_raw)?);
    let memory_mib = match &args.memory {
        Some(raw) => ui::parse_size_mib(raw).map_err(anyhow::Error::msg)?,
        None => agent.default_memory_mib(),
    };
    let cpus = args.cpus.unwrap_or_else(|| agent.default_cpus());
    let bindings = resolve_secrets_for_agent(agent, args.github, args.quiet)?;

    let existing = match common::sandbox_record(&name).await {
        Ok(handle) => Some(handle),
        Err(MicrosandboxError::SandboxNotFound(_)) => None,
        Err(error) => return Err(error.into()),
    };

    if let Some(handle) = existing {
        if !is_agent_managed(&handle) {
            anyhow::bail!(
                "sandbox `{name}` already exists and is not managed by `msb agent`; pick another `--name`"
            );
        }

        if args.fresh {
            // Confirm first, then prepare the replacement template BEFORE removing
            // the existing sandbox so a failed installer never deletes conversations.
            confirm_fresh(&name, args.yes)?;
            let checkpoint = prepare::ensure_template(agent, args.quiet).await?;
            remove_sandbox_for_fresh(&name, &handle, args.quiet).await?;
            let sandbox = create_from_template(
                &name,
                agent,
                &workspace,
                &checkpoint,
                cpus,
                memory_mib,
                idle_timeout,
                &bindings,
                args.quiet,
            )
            .await?;
            return run_agent_command(&sandbox, agent, &workspace, &bindings, &args).await;
        }

        let handle = wait_while_starting(&name).await?;
        if !is_agent_managed(&handle) {
            anyhow::bail!(
                "sandbox `{name}` already exists and is not managed by `msb agent`; pick another `--name`"
            );
        }
        let config = handle.config()?;
        validate_reattach_config(&name, &config, agent, &workspace)?;
        if !args.quiet {
            warn_ignored_reattach_flags(&name, &args);
        }
        verify_stored_secrets_exist(&name, agent, &config, handle.status_snapshot())?;

        let sandbox = reattach_existing(handle, agent, &bindings, args.quiet).await?;
        return run_agent_command(&sandbox, agent, &workspace, &bindings, &args).await;
    }

    let checkpoint = prepare::ensure_template(agent, args.quiet).await?;
    let sandbox = match create_from_template(
        &name,
        agent,
        &workspace,
        &checkpoint,
        cpus,
        memory_mib,
        idle_timeout,
        &bindings,
        args.quiet,
    )
    .await
    {
        Ok(sandbox) => sandbox,
        Err(error) if is_sandbox_already_exists(&error) => {
            // Another terminal created the workspace sandbox concurrently;
            // re-read its record and follow the normal checked re-attach path.
            let handle = wait_while_starting(&name).await?;
            if !is_agent_managed(&handle) {
                anyhow::bail!(
                    "sandbox `{name}` already exists and is not managed by `msb agent`; pick another `--name`"
                );
            }
            let config = handle.config()?;
            validate_reattach_config(&name, &config, agent, &workspace)?;
            if !args.quiet {
                warn_ignored_reattach_flags(&name, &args);
            }
            verify_stored_secrets_exist(&name, agent, &config, handle.status_snapshot())?;
            reattach_existing(handle, agent, &bindings, args.quiet).await?
        }
        Err(error) => return Err(error),
    };

    run_agent_command(&sandbox, agent, &workspace, &bindings, &args).await
}

/// Return whether a sandbox record carries the `agent.managed=true` label.
pub fn is_agent_managed(handle: &SandboxRecord) -> bool {
    handle
        .config()
        .ok()
        .and_then(|config| config.spec.labels.get(LABEL_MANAGED).cloned())
        .is_some_and(|value| value == LABEL_MANAGED_VALUE)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn validate_reattach_config(
    name: &str,
    config: &SandboxConfig,
    agent: AgentKind,
    workspace: &ResolvedWorkspace,
) -> anyhow::Result<()> {
    if let Some(found_agent) = config.spec.labels.get(LABEL_KIND)
        && found_agent != agent.as_str()
    {
        anyhow::bail!(
            "sandbox `{name}` was created for agent `{found_agent}`, not `{agent}`; choose another `--name` or pass `--fresh`"
        );
    }

    if let Some(found_hash) = config.spec.labels.get(LABEL_WORKSPACE_HASH)
        && found_hash != &workspace.hash
    {
        let found_name = config
            .spec
            .labels
            .get(LABEL_WORKSPACE_NAME)
            .map(String::as_str)
            .unwrap_or("unknown");
        anyhow::bail!(
            "sandbox `{name}` belongs to workspace `{found_name}`, not `{}`; choose another `--name` or pass `--fresh`",
            workspace.slug
        );
    }

    let existing_workdir = config.spec.runtime.workdir.as_deref();
    if existing_workdir != Some(workspace.guest_path.as_str()) {
        anyhow::bail!(
            "sandbox `{name}` mounts its workspace at `{}` instead of `{}`; choose another `--name` or pass `--fresh`",
            existing_workdir.unwrap_or("(unset)"),
            workspace.guest_path
        );
    }

    let existing_extras = collect_existing_extra_mounts(config);
    let requested_extras = collect_requested_extra_mounts(workspace);
    if existing_extras != requested_extras {
        anyhow::bail!(
            "sandbox `{name}` has different extra mounts than requested; choose another `--name` or pass `--fresh`"
        );
    }

    Ok(())
}

fn collect_existing_extra_mounts(config: &SandboxConfig) -> BTreeSet<(String, PathBuf, bool)> {
    config
        .spec
        .mounts
        .iter()
        .filter_map(|mount| match mount {
            VolumeMount::Bind {
                host,
                guest,
                options,
                ..
            } if guest.starts_with("/workspaces/") => {
                let normalized_host = std::fs::canonicalize(host).unwrap_or_else(|_| host.clone());
                Some((guest.clone(), normalized_host, options.readonly))
            }
            _ => None,
        })
        .collect()
}

fn collect_requested_extra_mounts(
    workspace: &ResolvedWorkspace,
) -> BTreeSet<(String, PathBuf, bool)> {
    workspace
        .extra_mounts
        .iter()
        .map(|mount| {
            let normalized_host =
                std::fs::canonicalize(&mount.host_path).unwrap_or_else(|_| mount.host_path.clone());
            (mount.guest_path.clone(), normalized_host, mount.readonly)
        })
        .collect()
}

fn ignored_reattach_flags(args: &AgentRunArgs) -> Vec<&'static str> {
    let mut ignored = Vec::new();
    if args.cpus.is_some() {
        ignored.push("--cpus");
    }
    if args.memory.is_some() {
        ignored.push("--memory");
    }
    if args.idle_timeout.is_some() {
        ignored.push("--idle-timeout");
    }
    ignored
}

fn warn_ignored_reattach_flags(name: &str, args: &AgentRunArgs) {
    let ignored = ignored_reattach_flags(args);
    if !ignored.is_empty() {
        ui::warn(&format!(
            "sandbox `{name}` already exists; ignoring {} (pass `--fresh` to recreate with new settings)",
            ignored.join(", ")
        ));
    }
}

fn verify_stored_secrets_exist(
    name: &str,
    agent: AgentKind,
    config: &SandboxConfig,
    status: SandboxStatus,
) -> anyhow::Result<()> {
    if !matches!(status, SandboxStatus::Stopped | SandboxStatus::Crashed) {
        return Ok(());
    }
    let Some(secrets) = config.spec.network.secrets.as_ref() else {
        return Ok(());
    };
    for entry in &secrets.secrets {
        let Some(SecretSource::Store { reference }) = entry.source.as_ref() else {
            continue;
        };
        if matches!(HostSecretStore::exists(reference), Ok(false)) {
            if let Some(provider) = ProviderKind::from_store_ref(reference) {
                anyhow::bail!(
                    "sandbox `{name}` references credential `{provider}` (`{reference}`), which is no longer in the host secret store; run `msb agent login {provider}` to restore it, or recreate the sandbox with `msb agent {agent} --fresh`"
                );
            }
            anyhow::bail!(
                "sandbox `{name}` references host secret `{reference}`, which is no longer in the host secret store; restore it or recreate the sandbox with `msb agent {agent} --fresh`"
            );
        }
    }
    Ok(())
}

fn confirm_fresh(name: &str, yes: bool) -> anyhow::Result<()> {
    if yes {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        anyhow::bail!(
            "`--fresh` will destroy `{name}` including its in-guest conversations and logins; pass `--yes` to confirm non-interactively"
        );
    }
    eprint!("Recreate `{name}`? This deletes its in-guest conversations and logins [y/N]: ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let normalized = answer.trim().to_ascii_lowercase();
    if normalized != "y" && normalized != "yes" {
        anyhow::bail!("aborted");
    }
    Ok(())
}

async fn remove_sandbox_for_fresh(
    name: &str,
    handle: &SandboxRecord,
    quiet: bool,
) -> anyhow::Result<()> {
    if matches!(
        handle.status_snapshot(),
        SandboxStatus::Running | SandboxStatus::Draining | SandboxStatus::Starting
    ) {
        let _ = handle.kill().await;
    }

    let spinner = if quiet {
        ui::Spinner::quiet()
    } else {
        ui::Spinner::start("Removing", name)
    };
    common::selected_context()?.sandboxes().remove(name).await?;
    spinner.finish_success("Removed");
    Ok(())
}

async fn reattach_existing(
    handle: SandboxRecord,
    agent: AgentKind,
    bindings: &[BoundSecret],
    quiet: bool,
) -> anyhow::Result<Sandbox> {
    let name = handle.name().to_string();
    let config = handle.config()?;
    let missing = missing_bindings(&config, bindings);

    let status = handle.status_snapshot();
    if !missing.is_empty() {
        match status {
            SandboxStatus::Stopped | SandboxStatus::Crashed => {
                let mut modify = handle.modify();
                for binding in &missing {
                    let allowed_hosts = binding.allowed_hosts;
                    let header_fields = binding.header_fields;
                    let substitution = microsandbox::sandbox::SecretSubstitution {
                        headers: true,
                        header_fields: header_fields.iter().map(|s| (*s).to_string()).collect(),
                        query: false,
                        body: false,
                    };
                    modify = modify.secret(|mut s| {
                        s = s
                            .env(binding.env_var)
                            .source(SecretSource::store(binding.store_ref))
                            .substitution(substitution);
                        for host in allowed_hosts {
                            s = s.allow(*host);
                        }
                        s
                    });
                }
                modify.apply().await?;
                if !quiet {
                    let names: Vec<&str> = missing.iter().map(|b| b.env_var).collect();
                    ui::notice(
                        "Credentials",
                        &format!(
                            "added newly stored secret(s) to `{name}`: {}",
                            names.join(", ")
                        ),
                    );
                }
            }
            SandboxStatus::Running | SandboxStatus::Draining => {
                let names: Vec<&str> = missing.iter().map(|b| b.env_var).collect();
                ui::warn(&format!(
                    "credential(s) {} were stored after `{name}` started; run `msb agent stop --name {name}` and re-run `msb agent {agent}` to bind them",
                    names.join(", ")
                ));
            }
            _ => {}
        }
    }

    match status {
        SandboxStatus::Running | SandboxStatus::Draining => Ok(handle.connect().await?),
        SandboxStatus::Stopped | SandboxStatus::Crashed => {
            let spinner = if quiet {
                ui::Spinner::quiet()
            } else {
                ui::Spinner::start("Starting", &name)
            };
            let sandbox = match handle.start().await {
                Ok(sandbox) => {
                    spinner.finish_clear();
                    sandbox
                }
                Err(error) => {
                    spinner.finish_clear();
                    return Err(error.into());
                }
            };
            // Detach immediately so exiting this terminal never stops the VM under other sessions.
            sandbox.detach().await?;
            Ok(sandbox)
        }
        other => anyhow::bail!("sandbox `{name}` is in state {other:?} and cannot be attached"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn create_from_template(
    name: &str,
    agent: AgentKind,
    workspace: &ResolvedWorkspace,
    checkpoint: &microsandbox::snapshot::Checkpoint,
    cpus: u8,
    memory_mib: u32,
    idle_timeout: Duration,
    bindings: &[BoundSecret],
    quiet: bool,
) -> anyhow::Result<Sandbox> {
    let context = common::selected_context()?;
    let mut builder = context
        .sandboxes()
        .builder(name)
        .override_snapshot_member(checkpoint)
        .cpus(cpus)
        .memory(memory_mib)
        .idle_timeout(idle_timeout)
        .user(AGENT_USER)
        .workdir(&workspace.guest_path)
        .network(|n| n.policy(NetworkPolicy::from_profiles([NetworkProfile::Public])));

    for (key, value) in agent.static_env() {
        builder = builder.env(key, value);
    }

    for (key, value) in workspace.labels(agent) {
        builder = builder.label(key, value);
    }

    let ws_host = workspace.host_path.clone();
    builder = builder.volume(&workspace.guest_path, move |m| {
        m.bind(&ws_host)
            .owner(AGENT_UID, AGENT_GID)
            .host_permissions(HostPermissions::Mirror)
    });

    if let Some(ref hooks_host) = workspace.git_hooks_host_path {
        let hooks_guest = format!("{}/.git/hooks", workspace.guest_path.trim_end_matches('/'));
        let hooks_host = hooks_host.clone();
        builder = builder.volume(&hooks_guest, move |m| {
            m.bind(&hooks_host).readonly().owner(AGENT_UID, AGENT_GID)
        });
    }

    for extra in &workspace.extra_mounts {
        let extra_host = extra.host_path.clone();
        let readonly = extra.readonly;
        builder = builder.volume(&extra.guest_path, move |m| {
            let m = m
                .bind(&extra_host)
                .owner(AGENT_UID, AGENT_GID)
                .host_permissions(HostPermissions::Mirror);
            if readonly { m.readonly() } else { m }
        });
    }

    for binding in bindings {
        let env_var = binding.env_var;
        let store_ref = binding.store_ref;
        let allowed_hosts = binding.allowed_hosts;
        let header_fields = binding.header_fields;
        builder = builder.secret(|mut s| {
            s = s
                .env(env_var)
                .source(SecretSource::store(store_ref))
                .substitute_in_header_fields(header_fields.iter().copied());
            for host in allowed_hosts {
                s = s.allow(*host);
            }
            s
        });
    }

    let (mut progress, task) = builder.detached(true).create_detached_with_progress()?;
    let mut display = if quiet {
        ui::PullProgressDisplay::quiet(name)
    } else {
        ui::PullProgressDisplay::new(name)
    };
    while let Some(event) = progress.recv().await {
        display.handle_creation_event(event);
    }
    display.finish();

    let sandbox = match task.await {
        Ok(Ok(sandbox)) => sandbox,
        Ok(Err(error)) => {
            return Err(anyhow::Error::new(error)
                .context(format!("failed to create agent sandbox `{name}`")));
        }
        Err(error) => return Err(anyhow::anyhow!("agent create task panicked: {error}")),
    };

    sandbox.detach().await?;
    Ok(sandbox)
}

async fn run_agent_command(
    sandbox: &Sandbox,
    agent: AgentKind,
    workspace: &ResolvedWorkspace,
    bindings: &[BoundSecret],
    args: &AgentRunArgs,
) -> anyhow::Result<()> {
    seed_agent_config_if_needed(sandbox, agent, bindings).await?;
    seed_git_author_if_needed(sandbox, workspace).await?;

    let has_primary_secret = !bindings.is_empty();
    if !args.quiet
        && !has_primary_secret
        && matches!(
            agent,
            AgentKind::Claude | AgentKind::Opencode | AgentKind::Agy
        )
    {
        ui::notice(
            "In-guest login",
            "no host credential is stored for this agent; an in-agent login persists on this sandbox's disk and is readable by guest code",
        );
    }
    if args.yolo && !args.quiet {
        match agent {
            AgentKind::Claude | AgentKind::Agy => ui::warn(
                "YOLO mode enabled (--dangerously-skip-permissions); the agent can modify mounted workspace files without prompting",
            ),
            AgentKind::Opencode => ui::warn(
                "YOLO mode enabled (--auto); the agent can modify mounted workspace files without prompting",
            ),
            AgentKind::Shell => {
                ui::notice("YOLO", "--yolo has no effect for the `shell` profile");
            }
        }
    }

    let (cmd, cmd_args) = agent.launch_command(args.yolo, &args.args);
    let interactive = io::stdin().is_terminal() && io::stdout().is_terminal();

    let exit_code = if interactive {
        sandbox
            .attach_with(&cmd, |a| {
                a.args(cmd_args).user(AGENT_USER).cwd(&workspace.guest_path)
            })
            .await?
    } else {
        let options = ExecOptionsBuilder::default()
            .args(cmd_args)
            .user(AGENT_USER)
            .cwd(&workspace.guest_path);
        if io::stdin().is_terminal() {
            exec::run_stream_no_stdin(sandbox, cmd, options, None, true).await?
        } else {
            exec::run_piped(sandbox, cmd, options, None, true, false).await?
        }
    };

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

async fn seed_agent_config_if_needed(
    sandbox: &Sandbox,
    agent: AgentKind,
    bindings: &[BoundSecret],
) -> anyhow::Result<()> {
    let target = match agent {
        AgentKind::Claude
            if bindings.iter().any(|b| {
                b.env_var == "CLAUDE_CODE_OAUTH_TOKEN" || b.env_var == "ANTHROPIC_API_KEY"
            }) =>
        {
            Some((
                format!("{AGENT_HOME}/.claude.json"),
                "hasCompletedOnboarding",
                serde_json::Value::Bool(true),
            ))
        }
        AgentKind::Agy if bindings.iter().any(|b| b.env_var == "GEMINI_API_KEY") => Some((
            format!("{AGENT_HOME}/.gemini/antigravity-cli/settings.json"),
            "modelProvider",
            serde_json::Value::String("gemini".to_string()),
        )),
        _ => None,
    };

    let Some((path, key, value)) = target else {
        return Ok(());
    };

    let read_out = sandbox
        .exec_with("/bin/sh", |e| {
            e.args(["-c", "if [ -f \"$1\" ]; then cat \"$1\"; fi", "_", &path])
                .user(AGENT_USER)
                .stdin_bytes(Vec::new())
        })
        .await?;
    if read_out.status().code != 0 {
        ui::warn(&format!(
            "failed to read {path}: {}",
            read_out.stderr().unwrap_or_default().trim()
        ));
        return Ok(());
    }

    let existing = read_out.stdout().unwrap_or_default();
    let updated = match merge_json_property(Some(&existing), key, value) {
        Ok(Some(updated)) => updated,
        Ok(None) => return Ok(()),
        Err(error) => {
            ui::warn(&format!(
                "leaving {path} unchanged because it could not be merged: {error}"
            ));
            return Ok(());
        }
    };

    let write_out = sandbox
        .exec_with("/bin/sh", |e| {
            e.args([
                "-c",
                "set -e; umask 077; mkdir -p \"$(dirname \"$1\")\"; tmp=\"$1.msb.tmp.$$\"; cat > \"$tmp\"; mv \"$tmp\" \"$1\"",
                "_",
                &path,
            ])
            .user(AGENT_USER)
            .stdin_bytes(updated.into_bytes())
        })
        .await?;
    if write_out.status().code != 0 {
        ui::warn(&format!(
            "failed to seed {agent} config at {path}: {}",
            write_out.stderr().unwrap_or_default().trim()
        ));
    }

    Ok(())
}

/// Copy only `user.name` and `user.email` from the host's effective git config
/// for `workspace` into the guest agent user's `~/.gitconfig` when unset.
///
/// Values are passed directly via argv (no shell interpolation). Credential
/// helpers, signing keys, includes, and other host git settings are never copied.
async fn seed_git_author_if_needed(
    sandbox: &Sandbox,
    workspace: &ResolvedWorkspace,
) -> anyhow::Result<()> {
    let (host_name, host_email) = read_host_git_author(&workspace.host_path);
    for (key, value) in [("user.name", host_name), ("user.email", host_email)] {
        let Some(value) = value else {
            continue;
        };

        let existing = sandbox
            .exec_with("git", |e| {
                e.args(["config", "--global", "--get", key])
                    .user(AGENT_USER)
                    .stdin_bytes(Vec::new())
            })
            .await?;
        let already_set =
            existing.status().code == 0 && !existing.stdout().unwrap_or_default().trim().is_empty();
        if already_set {
            continue;
        }

        let set_out = sandbox
            .exec_with("git", |e| {
                e.args(["config", "--global", key, &value])
                    .user(AGENT_USER)
                    .stdin_bytes(Vec::new())
            })
            .await?;
        if set_out.status().code != 0 {
            ui::warn(&format!(
                "failed to seed git {key} in guest: {}",
                set_out.stderr().unwrap_or_default().trim()
            ));
        }
    }

    Ok(())
}

fn read_host_git_author(workspace: &std::path::Path) -> (Option<String>, Option<String>) {
    (
        read_host_git_config_value(workspace, "user.name"),
        read_host_git_config_value(workspace, "user.email"),
    )
}

fn read_host_git_config_value(workspace: &std::path::Path, key: &str) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["config", "--get", key])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8(output.stdout).ok()?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_sandbox_already_exists(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<MicrosandboxError>(),
            Some(MicrosandboxError::SandboxAlreadyExists(_))
        )
    })
}

async fn wait_while_starting(name: &str) -> anyhow::Result<SandboxRecord> {
    const POLL_INTERVAL: Duration = Duration::from_millis(200);
    const MAX_WAIT: Duration = Duration::from_secs(30);

    let deadline = tokio::time::Instant::now() + MAX_WAIT;
    loop {
        let handle = common::sandbox_record(name).await?;
        if !matches!(
            handle.status_snapshot(),
            SandboxStatus::Starting | SandboxStatus::Created
        ) {
            return Ok(handle);
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(handle);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Merge a top-level property into an existing JSON object string on the host side.
///
/// Returns `Ok(None)` when the property already equals `value`. Returns `Err` when
/// existing content is non-empty and not a valid JSON object so callers never corrupt
/// user-managed files.
fn merge_json_property(
    existing: Option<&str>,
    key: &str,
    value: serde_json::Value,
) -> anyhow::Result<Option<String>> {
    let mut map = match existing.map(str::trim) {
        None | Some("") => serde_json::Map::new(),
        Some(raw) => {
            let parsed: serde_json::Value = serde_json::from_str(raw)?;
            let serde_json::Value::Object(map) = parsed else {
                anyhow::bail!("expected a JSON object");
            };
            map
        }
    };

    if map.get(key) == Some(&value) {
        return Ok(None);
    }
    map.insert(key.to_string(), value);
    let mut encoded = serde_json::to_string_pretty(&serde_json::Value::Object(map))?;
    encoded.push('\n');
    Ok(Some(encoded))
}

fn missing_bindings(config: &SandboxConfig, desired: &[BoundSecret]) -> Vec<BoundSecret> {
    let existing_secrets = config
        .spec
        .network
        .secrets
        .as_ref()
        .map(|cfg| cfg.secrets.as_slice())
        .unwrap_or(&[]);
    desired
        .iter()
        .filter(|binding| {
            !existing_secrets
                .iter()
                .any(|existing| existing.env_var == binding.env_var)
        })
        .cloned()
        .collect()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;

    use microsandbox::sandbox::{MountOptions, StatVirtualization};

    use super::*;

    fn sample_workspace(dir: &std::path::Path, extra: &[String]) -> ResolvedWorkspace {
        let project = dir.join("proj");
        fs::create_dir_all(&project).unwrap();
        ResolvedWorkspace::resolve(
            dir,
            &[project.to_string_lossy().into_owned()]
                .into_iter()
                .chain(extra.iter().cloned())
                .collect::<Vec<_>>(),
            false,
        )
        .unwrap()
    }

    fn matching_config(agent: AgentKind, workspace: &ResolvedWorkspace) -> SandboxConfig {
        let mut config = SandboxConfig::default();
        for (k, v) in workspace.labels(agent) {
            config.spec.labels.insert(k.to_string(), v);
        }
        config.spec.runtime.workdir = Some(workspace.guest_path.clone());
        for extra in &workspace.extra_mounts {
            config.spec.mounts.push(VolumeMount::Bind {
                host: extra.host_path.clone(),
                guest: extra.guest_path.clone(),
                options: MountOptions {
                    readonly: extra.readonly,
                    ..MountOptions::default()
                },
                stat_virtualization: StatVirtualization::Strict,
                host_permissions: HostPermissions::Mirror,
                follow_root_symlinks: false,
                quota_mib: None,
            });
        }
        config
    }

    #[test]
    fn merge_json_property_preserves_existing_keys_and_skips_noops() {
        let created = merge_json_property(None, "hasCompletedOnboarding", serde_json::json!(true))
            .unwrap()
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&created).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({ "hasCompletedOnboarding": true })
        );

        let merged = merge_json_property(
            Some(r#"{"installMethod":"native","numStartups":1}"#),
            "hasCompletedOnboarding",
            serde_json::json!(true),
        )
        .unwrap()
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(parsed["installMethod"], "native");
        assert_eq!(parsed["numStartups"], 1);
        assert_eq!(parsed["hasCompletedOnboarding"], true);

        let noop = merge_json_property(
            Some(&merged),
            "hasCompletedOnboarding",
            serde_json::json!(true),
        )
        .unwrap();
        assert!(noop.is_none());

        assert!(
            merge_json_property(
                Some("not-json"),
                "hasCompletedOnboarding",
                serde_json::json!(true)
            )
            .is_err()
        );
        assert!(
            merge_json_property(
                Some("[1,2,3]"),
                "hasCompletedOnboarding",
                serde_json::json!(true)
            )
            .is_err()
        );
    }

    #[test]
    fn validate_reattach_config_rejects_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let ws = sample_workspace(dir.path(), &[]);
        let ws_with_extra = sample_workspace(dir.path(), &[format!("{}:ro", docs.display())]);
        let config = matching_config(AgentKind::Claude, &ws);

        assert!(validate_reattach_config("s", &config, AgentKind::Claude, &ws).is_ok());

        let wrong_agent = validate_reattach_config("s", &config, AgentKind::Opencode, &ws)
            .unwrap_err()
            .to_string();
        assert!(wrong_agent.contains("claude") && wrong_agent.contains("opencode"));

        let other_dir = tempfile::tempdir().unwrap();
        let other_ws = sample_workspace(other_dir.path(), &[]);
        let wrong_ws = validate_reattach_config("s", &config, AgentKind::Claude, &other_ws)
            .unwrap_err()
            .to_string();
        assert!(wrong_ws.contains("belongs to workspace"));

        let mut mirrored_ws = ws.clone();
        mirrored_ws.guest_path = "/tmp/some-mirrored-path".to_string();
        let wrong_workdir = validate_reattach_config("s", &config, AgentKind::Claude, &mirrored_ws)
            .unwrap_err()
            .to_string();
        assert!(wrong_workdir.contains("--fresh"));

        let wrong_extras =
            validate_reattach_config("s", &config, AgentKind::Claude, &ws_with_extra)
                .unwrap_err()
                .to_string();
        assert!(wrong_extras.contains("extra mounts"));
    }

    #[test]
    fn ignored_reattach_flags_lists_only_supplied_flags() {
        let empty = AgentRunArgs::default();
        assert!(ignored_reattach_flags(&empty).is_empty());

        let full = AgentRunArgs {
            cpus: Some(4),
            memory: Some("8G".to_string()),
            idle_timeout: Some("10m".to_string()),
            ..AgentRunArgs::default()
        };
        assert_eq!(
            ignored_reattach_flags(&full),
            vec!["--cpus", "--memory", "--idle-timeout"]
        );
    }

    #[test]
    fn is_sandbox_already_exists_matches_wrapped_error() {
        let wrapped = anyhow::Error::new(MicrosandboxError::SandboxAlreadyExists("s".into()))
            .context("creating sandbox");
        assert!(is_sandbox_already_exists(&wrapped));

        let other = anyhow::Error::new(MicrosandboxError::SandboxNotFound("s".into()));
        assert!(!is_sandbox_already_exists(&other));
    }

    #[test]
    fn read_host_git_author_reads_local_repo_values_only() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo).unwrap();

        let status = std::process::Command::new("git")
            .args(["-C"])
            .arg(&repo)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());

        for (key, value) in [
            ("user.name", "Test Author's $HOME"),
            ("user.email", "test@example.com"),
        ] {
            let status = std::process::Command::new("git")
                .args(["-C"])
                .arg(&repo)
                .args(["config", key, value])
                .status()
                .unwrap();
            assert!(status.success());
        }

        let (name, email) = read_host_git_author(&repo);
        assert_eq!(name.as_deref(), Some("Test Author's $HOME"));
        assert_eq!(email.as_deref(), Some("test@example.com"));
    }
}
