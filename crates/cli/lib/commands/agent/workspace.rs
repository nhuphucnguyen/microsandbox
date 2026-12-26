//! Workspace path anchoring, broad-mount guards, git checks, and sandbox identity.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use microsandbox_utils::stable_hash_path;

use super::profile::AgentKind;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Label marking sandboxes managed by `msb agent`.
pub const LABEL_MANAGED: &str = "agent.managed";

/// Label value for managed agent sandboxes.
pub const LABEL_MANAGED_VALUE: &str = "true";

/// Label storing the agent profile (`claude`, `opencode`, `agy`, `shell`).
pub const LABEL_KIND: &str = "agent.kind";

/// Label storing the stable hash of the workspace canonical path.
pub const LABEL_WORKSPACE_HASH: &str = "agent.workspace_hash";

/// Label storing the human-friendly workspace directory name.
pub const LABEL_WORKSPACE_NAME: &str = "agent.workspace_name";

/// Default guest mount path for the primary workspace.
pub const DEFAULT_GUEST_WORKSPACE: &str = "/workspace";

/// Forbidden guest path prefixes when `--mirror-path` is enabled on Unix.
#[cfg(unix)]
const FORBIDDEN_MIRROR_PREFIXES: &[&str] = &[
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var",
    "/proc",
    "/sys",
    "/dev",
    "/tmp",
    "/root",
    "/home/agent",
    "/.msb",
];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resolved extra mount passed after the primary workspace path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraMount {
    /// Absolute host directory path (anchored against invocation cwd; symlinks preserved).
    pub host_path: PathBuf,

    /// Guest mount target under `/workspaces/<slug>`.
    pub guest_path: String,

    /// Whether the extra mount is read-only.
    pub readonly: bool,
}

/// Resolved primary workspace and associated metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWorkspace {
    /// Absolute host directory path (anchored against invocation cwd; symlinks preserved).
    pub host_path: PathBuf,

    /// Canonical path used for broad-mount checks and deterministic workspace hashing.
    pub canonical_path: PathBuf,

    /// Guest mount target (`/workspace` by default, or mirrored host path on Unix).
    pub guest_path: String,

    /// Human-readable workspace directory slug.
    pub slug: String,

    /// Short stable hash of `canonical_path`.
    pub hash: String,

    /// Whether `<host>/.git` is a regular file (linked git worktree).
    pub is_linked_worktree: bool,

    /// Real `<host>/.git/hooks` directory to overlay read-only inside the guest.
    pub git_hooks_host_path: Option<PathBuf>,

    /// Additional mounted directories.
    pub extra_mounts: Vec<ExtraMount>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ResolvedWorkspace {
    /// Resolve workspace and optional extra mount arguments against `cwd`.
    pub fn resolve(cwd: &Path, paths: &[String], mirror_path: bool) -> anyhow::Result<Self> {
        let (workspace_raw, extra_raw) = match paths.split_first() {
            Some((first, rest)) => (first.as_str(), rest),
            None => (".", &[][..]),
        };

        let host_path = anchor_directory(cwd, workspace_raw)?;
        let canonical_path = fs::canonicalize(&host_path).map_err(|error| {
            anyhow::anyhow!(
                "failed to resolve workspace path {}: {error}",
                host_path.display()
            )
        })?;
        reject_broad_mount(&canonical_path, dirs::home_dir().as_deref())?;

        let guest_path = resolve_guest_workspace_path(&host_path, &canonical_path, mirror_path)?;
        let (is_linked_worktree, git_hooks_host_path) = inspect_git_dir(&host_path);

        let base_name = canonical_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("workspace");
        let slug = sanitize_slug(base_name, 32);
        let hash = stable_hash_path(&canonical_path);

        let extra_mounts = resolve_extra_mounts(cwd, extra_raw, dirs::home_dir().as_deref())?;

        Ok(Self {
            host_path,
            canonical_path,
            guest_path,
            slug,
            hash,
            is_linked_worktree,
            git_hooks_host_path,
            extra_mounts,
        })
    }

    /// Derive the deterministic default sandbox name for `agent` and this workspace.
    pub fn default_sandbox_name(&self, agent: AgentKind) -> String {
        let short_hash = &self.hash[..self.hash.len().min(8)];
        format!("agent-{}-{}-{short_hash}", agent.as_str(), self.slug)
    }

    /// Compute the stable workspace hash for `cwd` (used by `ls`, `stop`, and `rm`).
    pub fn hash_for_dir(cwd: &Path) -> anyhow::Result<String> {
        let canonical = fs::canonicalize(cwd).map_err(|error| {
            anyhow::anyhow!(
                "failed to resolve current directory {}: {error}",
                cwd.display()
            )
        })?;
        Ok(stable_hash_path(&canonical))
    }

    /// Labels attached to every agent sandbox managed for this workspace.
    pub fn labels(&self, agent: AgentKind) -> Vec<(&'static str, String)> {
        vec![
            (LABEL_MANAGED, LABEL_MANAGED_VALUE.to_string()),
            (LABEL_KIND, agent.as_str().to_string()),
            (LABEL_WORKSPACE_HASH, self.hash.clone()),
            (LABEL_WORKSPACE_NAME, self.slug.clone()),
        ]
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn anchor_directory(cwd: &Path, raw: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        cwd.is_absolute(),
        "workspace base directory must be absolute: {}",
        cwd.display()
    );
    anyhow::ensure!(!raw.is_empty(), "workspace path cannot be empty");

    let candidate = Path::new(raw);
    let anchored = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if raw == "." {
        cwd.to_path_buf()
    } else {
        cwd.join(candidate)
    };

    let metadata = fs::metadata(&anchored).map_err(|error| {
        anyhow::anyhow!(
            "workspace path {} is unavailable: {error}",
            anchored.display()
        )
    })?;
    anyhow::ensure!(
        metadata.is_dir(),
        "workspace path {} is not a directory",
        anchored.display()
    );
    Ok(anchored)
}

fn reject_broad_mount(canonical_target: &Path, home_dir: Option<&Path>) -> anyhow::Result<()> {
    if canonical_target.parent().is_none() {
        anyhow::bail!(
            "refusing to mount filesystem root `{}` into an agent sandbox",
            canonical_target.display()
        );
    }

    if let Some(home) = home_dir
        && let Ok(canonical_home) = fs::canonicalize(home)
    {
        if canonical_target == canonical_home {
            anyhow::bail!(
                "refusing to mount home directory `{}` into an agent sandbox; pick a project directory instead",
                canonical_target.display()
            );
        }
        if canonical_home.starts_with(canonical_target) {
            anyhow::bail!(
                "refusing to mount `{}` because it contains your home directory `{}`",
                canonical_target.display(),
                canonical_home.display()
            );
        }
    }

    Ok(())
}

fn resolve_guest_workspace_path(
    host_path: &Path,
    canonical_path: &Path,
    mirror_path: bool,
) -> anyhow::Result<String> {
    if !mirror_path {
        return Ok(DEFAULT_GUEST_WORKSPACE.to_string());
    }

    #[cfg(not(unix))]
    {
        let _ = (host_path, canonical_path);
        anyhow::bail!("`--mirror-path` is supported only on Unix hosts");
    }

    #[cfg(unix)]
    {
        let mirrored = canonical_path.to_string_lossy().into_owned();
        if FORBIDDEN_MIRROR_PREFIXES.iter().any(|prefix| {
            let prefix_path = Path::new(prefix);
            canonical_path == prefix_path || canonical_path.starts_with(prefix_path)
        }) {
            anyhow::bail!(
                "refusing to mirror `{}` inside the guest because it overlaps a system path",
                host_path.display()
            );
        }
        Ok(mirrored)
    }
}

fn inspect_git_dir(workspace: &Path) -> (bool, Option<PathBuf>) {
    let git_path = workspace.join(".git");
    let Ok(git_meta) = fs::symlink_metadata(&git_path) else {
        return (false, None);
    };

    if git_meta.is_file() {
        return (true, None);
    }

    if git_meta.is_dir() && !git_meta.file_type().is_symlink() {
        let hooks_path = git_path.join("hooks");
        if let Ok(hooks_meta) = fs::symlink_metadata(&hooks_path)
            && hooks_meta.is_dir()
            && !hooks_meta.file_type().is_symlink()
        {
            return (false, Some(hooks_path));
        }
    }

    (false, None)
}

fn resolve_extra_mounts(
    cwd: &Path,
    specs: &[String],
    home_dir: Option<&Path>,
) -> anyhow::Result<Vec<ExtraMount>> {
    let mut used_targets = HashSet::new();
    let mut mounts = Vec::with_capacity(specs.len());

    for spec in specs {
        let (raw_path, readonly) = parse_extra_mount_spec(spec)?;
        let host_path = anchor_directory(cwd, raw_path)?;
        let canonical = fs::canonicalize(&host_path).map_err(|error| {
            anyhow::anyhow!(
                "failed to resolve extra mount path {}: {error}",
                host_path.display()
            )
        })?;
        reject_broad_mount(&canonical, home_dir)?;

        let base_name = canonical
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("extra");
        let base_slug = sanitize_slug(base_name, 32);
        let mut candidate = format!("/workspaces/{base_slug}");
        let mut suffix = 2usize;
        while !used_targets.insert(candidate.clone()) {
            candidate = format!("/workspaces/{base_slug}-{suffix}");
            suffix += 1;
        }

        mounts.push(ExtraMount {
            host_path,
            guest_path: candidate,
            readonly,
        });
    }

    Ok(mounts)
}

fn parse_extra_mount_spec(spec: &str) -> anyhow::Result<(&str, bool)> {
    if let Some(path) = spec.strip_suffix(":ro") {
        anyhow::ensure!(!path.is_empty(), "extra mount path cannot be empty: {spec}");
        return Ok((path, true));
    }
    if let Some(path) = spec.strip_suffix(":rw") {
        anyhow::ensure!(!path.is_empty(), "extra mount path cannot be empty: {spec}");
        return Ok((path, false));
    }
    anyhow::ensure!(!spec.is_empty(), "extra mount path cannot be empty");
    Ok((spec, false))
}

fn sanitize_slug(raw: &str, max_len: usize) -> String {
    let mut slug = String::new();
    let mut last_was_dash = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_was_dash = false;
        } else if !last_was_dash && !slug.is_empty() {
            slug.push('-');
            last_was_dash = true;
        }
        if slug.len() >= max_len {
            break;
        }
    }

    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed.to_string()
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_root_home_and_parent_of_home_including_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let fake_home = dir.path().join("home").join("user");
        let parent = fake_home.parent().unwrap();
        let project = fake_home.join("project");
        fs::create_dir_all(&project).unwrap();

        assert!(reject_broad_mount(Path::new("/"), Some(&fake_home)).is_err());
        assert!(
            reject_broad_mount(&fs::canonicalize(&fake_home).unwrap(), Some(&fake_home)).is_err()
        );
        assert!(reject_broad_mount(&fs::canonicalize(parent).unwrap(), Some(&fake_home)).is_err());
        assert!(reject_broad_mount(&fs::canonicalize(&project).unwrap(), Some(&fake_home)).is_ok());

        #[cfg(unix)]
        {
            let link_to_home = dir.path().join("home-link");
            std::os::unix::fs::symlink(&fake_home, &link_to_home).unwrap();
            let resolved_link = fs::canonicalize(&link_to_home).unwrap();
            assert!(reject_broad_mount(&resolved_link, Some(&fake_home)).is_err());
        }
    }

    #[test]
    fn resolves_workspace_from_different_cwds_to_same_identity() {
        let dir = tempfile::tempdir().unwrap();
        let dir_a = dir.path().join("a");
        let dir_b = dir.path().join("b");
        let project = dir.path().join("my-project");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::create_dir_all(&project).unwrap();

        let ws_a = ResolvedWorkspace::resolve(&dir_a, &["../my-project".into()], false).unwrap();
        let ws_b = ResolvedWorkspace::resolve(&dir_b, &["../my-project".into()], false).unwrap();

        assert_eq!(ws_a.hash, ws_b.hash);
        assert_eq!(
            ws_a.default_sandbox_name(AgentKind::Claude),
            ws_b.default_sandbox_name(AgentKind::Claude)
        );
        assert_eq!(ws_a.guest_path, DEFAULT_GUEST_WORKSPACE);
        assert_eq!(ws_a.host_path, dir_a.join("../my-project"));
    }

    #[test]
    fn rejects_missing_and_file_workspace_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        fs::write(&file, "hi").unwrap();

        assert!(ResolvedWorkspace::resolve(dir.path(), &["missing".into()], false).is_err());
        assert!(ResolvedWorkspace::resolve(dir.path(), &["not-a-dir".into()], false).is_err());
    }

    #[test]
    fn detects_linked_worktree_and_real_git_hooks_dir() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let hooks = repo.join(".git").join("hooks");
        fs::create_dir_all(&hooks).unwrap();

        let ws = ResolvedWorkspace::resolve(dir.path(), &["repo".into()], false).unwrap();
        assert!(!ws.is_linked_worktree);
        assert_eq!(
            ws.git_hooks_host_path,
            Some(repo.join(".git").join("hooks"))
        );

        let worktree = dir.path().join("wt");
        fs::create_dir_all(&worktree).unwrap();
        fs::write(worktree.join(".git"), "gitdir: ../repo/.git/worktrees/wt\n").unwrap();

        let wt = ResolvedWorkspace::resolve(dir.path(), &["wt".into()], false).unwrap();
        assert!(wt.is_linked_worktree);
        assert_eq!(wt.git_hooks_host_path, None);
    }

    #[test]
    fn deduplicates_extra_mounts_and_parses_ro_rw() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("main");
        let one = dir.path().join("a").join("docs");
        let two = dir.path().join("b").join("docs");
        fs::create_dir_all(&main).unwrap();
        fs::create_dir_all(&one).unwrap();
        fs::create_dir_all(&two).unwrap();

        let ws = ResolvedWorkspace::resolve(
            dir.path(),
            &["main".into(), "a/docs:ro".into(), "b/docs:rw".into()],
            false,
        )
        .unwrap();

        assert_eq!(ws.extra_mounts.len(), 2);
        assert_eq!(ws.extra_mounts[0].guest_path, "/workspaces/docs");
        assert!(ws.extra_mounts[0].readonly);
        assert_eq!(ws.extra_mounts[1].guest_path, "/workspaces/docs-2");
        assert!(!ws.extra_mounts[1].readonly);
    }

    #[test]
    fn default_sandbox_name_is_bounded_and_sanitized() {
        let dir = tempfile::tempdir().unwrap();
        let long_name = format!("My Project — {} {}", "αβγ", "x".repeat(120));
        let path = dir.path().join(&long_name);
        fs::create_dir_all(&path).unwrap();

        let ws = ResolvedWorkspace::resolve(dir.path(), &[long_name], false).unwrap();
        let name = ws.default_sandbox_name(AgentKind::Opencode);
        assert!(name.len() <= 128);
        assert!(name.starts_with("agent-opencode-my-project-"));
    }

    #[cfg(unix)]
    #[test]
    fn mirror_path_rejects_system_prefixes_and_accepts_user_project() {
        let project = Path::new("/opt/work/proj");
        assert_eq!(
            resolve_guest_workspace_path(project, project, true).unwrap(),
            "/opt/work/proj"
        );
        for forbidden in [
            "/etc/ssh",
            "/tmp/proj",
            "/var/lib",
            "/home/agent/work",
            "/.msb/data",
        ] {
            let path = Path::new(forbidden);
            assert!(
                resolve_guest_workspace_path(path, path, true).is_err(),
                "expected {forbidden} to be rejected"
            );
        }
    }
}
