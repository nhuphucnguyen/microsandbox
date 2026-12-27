//! `msb agent ls|stop|rm` — lifecycle commands scoped to agent-managed sandboxes.

use std::collections::BTreeMap;
use std::path::Path;

use clap::Args;
use console::style;
use microsandbox::sandbox::{SandboxConfig, SandboxRecord, SandboxStatus, VolumeMount};

use crate::commands::{self, common};
use crate::ui::{self, OutputFormat};

use super::run::is_agent_managed;
use super::state;
use super::workspace::{
    DEFAULT_GUEST_WORKSPACE, LABEL_ALIAS, LABEL_KIND, LABEL_MANAGED, LABEL_MANAGED_VALUE,
    LABEL_WORKSPACE_HASH, LABEL_WORKSPACE_NAME, ResolvedWorkspace,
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

/// Remove agent-managed sandboxes (defaults to the current directory).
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct AgentLsEntry {
    name: String,
    agent: String,
    alias: Option<String>,
    address: String,
    custom_name: bool,
    workspace: String,
    workspace_hash: String,
    workspace_path: String,
    read_only: bool,
    access: String,
    status: String,
    sessions: Vec<String>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// List agent-managed sandboxes grouped by project (current directory by default).
pub async fn run_ls(args: LsArgs) -> anyhow::Result<()> {
    let sandboxes = list_managed_sandboxes(args.all).await?;
    let context = common::selected_context()?;
    let agents_dir = context.as_local().map(state::agents_dir);

    let entries: Vec<AgentLsEntry> = sandboxes
        .iter()
        .map(|handle| extract_ls_entry(handle, agents_dir.as_deref()))
        .collect();
    let grouped = group_entries_by_project(entries);

    if args.format == Some(OutputFormat::Json) {
        let json_entries: Vec<serde_json::Value> = grouped
            .into_iter()
            .flat_map(|(_, mut project_entries)| {
                project_entries.sort_by(|a, b| (&a.address, &a.name).cmp(&(&b.address, &b.name)));
                project_entries
            })
            .map(ls_entry_to_json)
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_entries)?);
        return Ok(());
    }

    if grouped.is_empty() {
        eprintln!("No agent sandboxes found.");
        return Ok(());
    }

    for (idx, (project_path, mut project_entries)) in grouped.into_iter().enumerate() {
        if idx > 0 {
            println!();
        }
        println!("{}", style(&project_path).bold());
        project_entries.sort_by(|a, b| (&a.address, &a.name).cmp(&(&b.address, &b.name)));

        let mut table = ui::Table::new(&["ADDRESS", "ACCESS", "STATUS", "SESSIONS", "NAME"]);
        for entry in project_entries {
            let sessions_display = format_sessions_summary(&entry.sessions);
            table.add_row(vec![
                entry.address,
                entry.access,
                ui::format_status(&entry.status),
                sessions_display,
                entry.name,
            ]);
        }
        table.print();
    }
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
            Ok(()) => {
                if let Some(local) = context.as_local()
                    && let Err(error) =
                        state::remove_sandbox_sessions(&state::agents_dir(local), &name)
                    && !args.quiet
                {
                    ui::warn(&format!(
                        "failed to remove stored sessions for `{name}`: {error}"
                    ));
                }
                spinner.finish_success("Removed");
            }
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

fn extract_ls_entry(handle: &SandboxRecord, agents_dir: Option<&Path>) -> AgentLsEntry {
    let name = handle.name().to_string();
    let status = format!("{:?}", handle.status_snapshot());
    let sessions = agents_dir
        .map(|dir| state::list_session_names(dir, &name))
        .unwrap_or_default();
    let Ok(config) = handle.config() else {
        return AgentLsEntry {
            name,
            agent: "-".to_string(),
            alias: None,
            address: "-".to_string(),
            custom_name: false,
            workspace: "-".to_string(),
            workspace_hash: String::new(),
            workspace_path: "-".to_string(),
            read_only: false,
            access: "-".to_string(),
            status,
            sessions,
        };
    };
    build_ls_entry_from_config(name, &config, status, sessions)
}

fn build_ls_entry_from_config(
    name: String,
    config: &SandboxConfig,
    status: String,
    sessions: Vec<String>,
) -> AgentLsEntry {
    let agent = config
        .spec
        .labels
        .get(LABEL_KIND)
        .cloned()
        .unwrap_or_else(|| "-".to_string());
    let alias = config.spec.labels.get(LABEL_ALIAS).cloned();
    let workspace = config
        .spec
        .labels
        .get(LABEL_WORKSPACE_NAME)
        .cloned()
        .unwrap_or_else(|| "-".to_string());
    let workspace_hash = config
        .spec
        .labels
        .get(LABEL_WORKSPACE_HASH)
        .cloned()
        .unwrap_or_default();

    let expected_default =
        expected_default_sandbox_name(&agent, &workspace, &workspace_hash, alias.as_deref());
    let custom_name = expected_default.is_some_and(|expected| expected != name);
    let address = if custom_name {
        format!("{agent} (--name {name})")
    } else {
        match &alias {
            Some(alias) => format!("{agent}:{alias}"),
            None => agent.clone(),
        }
    };

    // Host path and access come strictly from the sandbox's own mount config, never labels.
    let target_guest = config
        .spec
        .runtime
        .workdir
        .as_deref()
        .unwrap_or(DEFAULT_GUEST_WORKSPACE);
    let primary_mount = config
        .spec
        .mounts
        .iter()
        .find_map(|mount| match mount {
            VolumeMount::Bind {
                host,
                guest,
                options,
                ..
            } if guest == target_guest => Some((host, options.readonly)),
            _ => None,
        })
        .or_else(|| {
            config.spec.mounts.iter().find_map(|mount| match mount {
                VolumeMount::Bind {
                    host,
                    guest,
                    options,
                    ..
                } if guest == DEFAULT_GUEST_WORKSPACE => Some((host, options.readonly)),
                _ => None,
            })
        });

    let (workspace_path, read_only, access) = match primary_mount {
        Some((host, ro)) => (
            host.display().to_string(),
            ro,
            if ro { "ro" } else { "rw" }.to_string(),
        ),
        None => ("-".to_string(), false, "-".to_string()),
    };

    AgentLsEntry {
        name,
        agent,
        alias,
        address,
        custom_name,
        workspace,
        workspace_hash,
        workspace_path,
        read_only,
        access,
        status,
        sessions,
    }
}

fn expected_default_sandbox_name(
    agent: &str,
    workspace: &str,
    workspace_hash: &str,
    alias: Option<&str>,
) -> Option<String> {
    if workspace_hash.len() < 8 {
        return None;
    }
    let short_hash = &workspace_hash[..8];
    Some(match alias {
        Some(alias) => format!("agent-{agent}-{workspace}-{short_hash}-{alias}"),
        None => format!("agent-{agent}-{workspace}-{short_hash}"),
    })
}

fn ls_entry_to_json(entry: AgentLsEntry) -> serde_json::Value {
    let address_json = if entry.custom_name {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(entry.address)
    };
    serde_json::json!({
        "name": entry.name,
        "agent": entry.agent,
        "alias": entry.alias,
        "address": address_json,
        "custom_name": entry.custom_name,
        "workspace": entry.workspace,
        "workspace_hash": entry.workspace_hash,
        "workspace_path": entry.workspace_path,
        "access": entry.access,
        "read_only": entry.read_only,
        "status": entry.status,
        "sessions": entry.sessions,
    })
}

fn format_sessions_summary(sessions: &[String]) -> String {
    let mut named = Vec::new();
    let mut discuss_count = 0usize;
    for s in sessions {
        if s.starts_with(state::DISCUSS_SESSION_PREFIX) {
            discuss_count += 1;
        } else {
            named.push(s.as_str());
        }
    }
    let discuss_label = match discuss_count {
        0 => None,
        1 => Some("1 discussion".to_string()),
        n => Some(format!("{n} discussions")),
    };
    match (named.is_empty(), discuss_label) {
        (true, None) => "-".to_string(),
        (false, None) => named.join(", "),
        (true, Some(d)) => d,
        (false, Some(d)) => format!("{} (+{d})", named.join(", ")),
    }
}

fn group_entries_by_project(entries: Vec<AgentLsEntry>) -> Vec<(String, Vec<AgentLsEntry>)> {
    let mut by_hash: BTreeMap<String, Vec<AgentLsEntry>> = BTreeMap::new();
    for entry in entries {
        let key = if entry.workspace_hash.is_empty() {
            format!("path:{}", entry.workspace_path)
        } else {
            entry.workspace_hash.clone()
        };
        by_hash.entry(key).or_default().push(entry);
    }

    let mut groups: Vec<(String, String, Vec<AgentLsEntry>)> = by_hash
        .into_iter()
        .map(|(hash, items)| {
            let header_path = resolve_group_header_path(&items);
            (header_path, hash, items)
        })
        .collect();
    groups.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    groups
        .into_iter()
        .map(|(path, _, items)| (path, items))
        .collect()
}

fn resolve_group_header_path(entries: &[AgentLsEntry]) -> String {
    for entry in entries {
        if entry.workspace_path != "-"
            && let Ok(canonical) = std::fs::canonicalize(&entry.workspace_path)
        {
            return canonical.display().to_string();
        }
    }
    entries
        .iter()
        .map(|e| &e.workspace_path)
        .filter(|p| p.as_str() != "-")
        .min_by_key(|p| (p.len(), p.as_str()))
        .cloned()
        .unwrap_or_else(|| "-".to_string())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use microsandbox::sandbox::{HostPermissions, MountOptions, StatVirtualization};

    use super::*;

    fn test_config(
        agent: &str,
        alias: Option<&str>,
        hash: &str,
        host_path: &str,
        readonly: bool,
    ) -> SandboxConfig {
        let mut cfg = SandboxConfig::default();
        cfg.spec
            .labels
            .insert(LABEL_KIND.to_string(), agent.to_string());
        cfg.spec
            .labels
            .insert(LABEL_WORKSPACE_NAME.to_string(), "app".to_string());
        cfg.spec
            .labels
            .insert(LABEL_WORKSPACE_HASH.to_string(), hash.to_string());
        if let Some(a) = alias {
            cfg.spec
                .labels
                .insert(LABEL_ALIAS.to_string(), a.to_string());
        }
        cfg.spec.runtime.workdir = Some(DEFAULT_GUEST_WORKSPACE.to_string());
        cfg.spec.mounts.push(VolumeMount::Bind {
            host: PathBuf::from(host_path),
            guest: DEFAULT_GUEST_WORKSPACE.to_string(),
            options: MountOptions {
                readonly,
                ..MountOptions::default()
            },
            stat_virtualization: StatVirtualization::Strict,
            host_permissions: HostPermissions::Mirror,
            follow_root_symlinks: false,
            quota_mib: None,
        });
        cfg
    }

    #[test]
    fn groups_distinct_projects_with_same_folder_name() {
        let cfg1_rw = test_config("claude", None, "hash1111", "/work/team-a/app", false);
        let cfg1_ro = test_config(
            "claude",
            Some("reviewer"),
            "hash1111",
            "/work/team-a/app",
            true,
        );
        let cfg2 = test_config("opencode", None, "hash2222", "/work/team-b/app", false);

        let e1 = build_ls_entry_from_config(
            "agent-claude-app-hash1111".into(),
            &cfg1_rw,
            "Running".into(),
            vec!["main".into()],
        );
        let e2 = build_ls_entry_from_config(
            "agent-claude-app-hash1111-reviewer".into(),
            &cfg1_ro,
            "Stopped".into(),
            vec![],
        );
        let e3 = build_ls_entry_from_config(
            "agent-opencode-app-hash2222".into(),
            &cfg2,
            "Running".into(),
            vec!["review".into()],
        );

        assert_eq!(e1.address, "claude");
        assert_eq!(e1.access, "rw");
        assert_eq!(e2.address, "claude:reviewer");
        assert_eq!(e2.access, "ro");
        assert_eq!(e2.alias.as_deref(), Some("reviewer"));
        assert_eq!(e3.workspace_path, "/work/team-b/app");

        let grouped = group_entries_by_project(vec![e1, e2, e3]);
        assert_eq!(grouped.len(), 2);
        let keys: Vec<&str> = grouped.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(keys, vec!["/work/team-a/app", "/work/team-b/app"]);
        assert_eq!(grouped[0].1.len(), 2);
        assert_eq!(grouped[1].1.len(), 1);
    }

    #[test]
    fn groups_same_workspace_hash_across_different_paths() {
        let cfg_real = test_config("claude", None, "hash1111", "/work/real/app", false);
        let cfg_sym = test_config("opencode", None, "hash1111", "/work/link/app", true);
        let e1 = build_ls_entry_from_config(
            "agent-claude-app-hash1111".into(),
            &cfg_real,
            "Running".into(),
            vec![],
        );
        let e2 = build_ls_entry_from_config(
            "agent-opencode-app-hash1111".into(),
            &cfg_sym,
            "Stopped".into(),
            vec![],
        );

        let grouped = group_entries_by_project(vec![e1, e2]);
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].1.len(), 2);
    }

    #[test]
    fn custom_name_is_labeled_distinctly_in_text_and_json() {
        let cfg = test_config("claude", None, "hash1111", "/work/app", false);
        let entry = build_ls_entry_from_config("custom".into(), &cfg, "Stopped".into(), vec![]);
        assert!(entry.custom_name);
        assert_eq!(entry.address, "claude (--name custom)");

        let json = ls_entry_to_json(entry);
        assert_eq!(json["custom_name"], true);
        assert!(json["address"].is_null());
        assert_eq!(json["name"], "custom");
    }

    #[test]
    fn formats_sessions_summary_with_discussion_count() {
        assert_eq!(format_sessions_summary(&[]), "-");
        assert_eq!(
            format_sessions_summary(&["main".into(), "auth".into()]),
            "main, auth"
        );
        assert_eq!(
            format_sessions_summary(&["discuss-1-a".into()]),
            "1 discussion"
        );
        assert_eq!(
            format_sessions_summary(&[
                "main".into(),
                "auth".into(),
                "discuss-1-a".into(),
                "discuss-2-a".into(),
                "discuss-3-a".into(),
                "discuss-4-a".into(),
            ]),
            "main, auth (+4 discussions)"
        );
    }
}
