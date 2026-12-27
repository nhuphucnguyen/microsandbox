//! Host-side locking, session persistence, and untrusted output sanitization for `msb agent`.
//!
//! All state written by this module lives under `$MSB_HOME/agents/`, strictly outside
//! `sbx/guest-state/` so guest code can never read or tamper with host locks or session mappings.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use microsandbox::LocalContext;
use microsandbox_utils::process_lock::{
    lock_exclusive, lock_shared, open_lock_file, try_lock_exclusive, try_lock_shared, unlock,
};
use microsandbox_utils::stable_hash_path;
use serde::{Deserialize, Serialize};

use super::profile::AgentKind;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Current schema version for host-side session mapping files.
const SESSION_SCHEMA_VERSION: u32 = 1;

/// Maximum length for a user-chosen session name (`--session`).
pub const MAX_SESSION_NAME_LEN: usize = 64;

/// Maximum length for an agent-returned session or conversation ID.
pub const MAX_AGENT_SESSION_ID_LEN: usize = 128;

/// Prefix used for auto-generated per-discussion session names.
pub const DISCUSS_SESSION_PREFIX: &str = "discuss-";

/// Maximum number of `discuss-*` session entries retained per sandbox.
pub const MAX_RETAINED_DISCUSS_SESSIONS: usize = 5;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Process-held cooperative file lock stored under `$MSB_HOME/agents/locks/`.
#[derive(Debug)]
pub struct HostLockGuard {
    file: Option<File>,
}

/// Persisted session-ID mappings for one agent-managed sandbox.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SandboxSessions {
    /// Schema version (`1`).
    pub version: u32,

    /// Sandbox name owning these sessions.
    pub sandbox: String,

    /// Agent kind (`claude`, `opencode`, `agy`).
    pub agent: String,

    /// Mapping from user-chosen session name (e.g. `main`) to agent session state.
    #[serde(default)]
    pub sessions: BTreeMap<String, StoredSession>,
}

/// One stored agent session entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    /// Validated in-guest agent session or conversation ID.
    pub agent_session_id: String,

    /// RFC 3339 timestamp of the last successful update.
    pub updated_at: String,
}

/// Long-lived, latched Ctrl-C listener shared across an entire CLI command.
#[derive(Clone)]
pub struct ShutdownSignal {
    rx: tokio::sync::watch::Receiver<bool>,
}

/// Sentinel error returned when the user interrupts setup or execution with Ctrl-C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interrupted;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostLockGuard {
    /// Acquire an exclusive host lock, blocking until available.
    pub async fn acquire_exclusive(path: PathBuf) -> anyhow::Result<Self> {
        let file = tokio::task::spawn_blocking(move || -> anyhow::Result<File> {
            let file = open_prepared_lock_file(&path)?;
            lock_exclusive(&file)
                .map_err(|error| anyhow::anyhow!("failed to lock {}: {error}", path.display()))?;
            Ok(file)
        })
        .await
        .map_err(|error| anyhow::anyhow!("lock task panicked: {error}"))??;
        Ok(Self { file: Some(file) })
    }

    /// Try to acquire an exclusive host lock without blocking.
    ///
    /// Returns `Ok(None)` when another process already holds the lock.
    pub async fn try_acquire_exclusive(path: PathBuf) -> anyhow::Result<Option<Self>> {
        let file = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<File>> {
            let file = open_prepared_lock_file(&path)?;
            let acquired = try_lock_exclusive(&file).map_err(|error| {
                anyhow::anyhow!("failed to try-lock {}: {error}", path.display())
            })?;
            Ok(acquired.then_some(file))
        })
        .await
        .map_err(|error| anyhow::anyhow!("lock task panicked: {error}"))??;
        Ok(file.map(|f| Self { file: Some(f) }))
    }

    /// Acquire a shared host lock, blocking until available.
    pub async fn acquire_shared(path: PathBuf) -> anyhow::Result<Self> {
        let file = tokio::task::spawn_blocking(move || -> anyhow::Result<File> {
            let file = open_prepared_lock_file(&path)?;
            lock_shared(&file).map_err(|error| {
                anyhow::anyhow!("failed to acquire shared lock {}: {error}", path.display())
            })?;
            Ok(file)
        })
        .await
        .map_err(|error| anyhow::anyhow!("lock task panicked: {error}"))??;
        Ok(Self { file: Some(file) })
    }

    /// Try to acquire a shared host lock without blocking.
    ///
    /// Returns `Ok(None)` when another process currently holds an exclusive lock.
    pub async fn try_acquire_shared(path: PathBuf) -> anyhow::Result<Option<Self>> {
        let file = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<File>> {
            let file = open_prepared_lock_file(&path)?;
            let acquired = try_lock_shared(&file).map_err(|error| {
                anyhow::anyhow!("failed to try-lock shared {}: {error}", path.display())
            })?;
            Ok(acquired.then_some(file))
        })
        .await
        .map_err(|error| anyhow::anyhow!("lock task panicked: {error}"))??;
        Ok(file.map(|f| Self { file: Some(f) }))
    }
}

impl ShutdownSignal {
    /// Install a single background Ctrl-C listener that latches once triggered.
    ///
    /// A second Ctrl-C received during cleanup exits the process immediately with code `130`.
    pub fn install() -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = tx.send(true);
                if tokio::signal::ctrl_c().await.is_ok() {
                    std::process::exit(130);
                }
            }
        });
        Self { rx }
    }

    /// Return whether Ctrl-C has already been received.
    pub fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    /// Return `Err(Interrupted)` if Ctrl-C has already been received.
    pub fn check_cancelled(&self) -> anyhow::Result<()> {
        if self.is_triggered() {
            return Err(interrupted_error());
        }
        Ok(())
    }

    /// Wait until Ctrl-C is received (returns immediately if already latched).
    pub async fn cancelled(&self) {
        if self.is_triggered() {
            return;
        }
        let mut rx = self.rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn channel() -> (tokio::sync::watch::Sender<bool>, Self) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        (tx, Self { rx })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interrupted")
    }
}

impl std::error::Error for Interrupted {}

impl Drop for HostLockGuard {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = unlock(&file);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Construct a typed [`Interrupted`] error.
pub fn interrupted_error() -> anyhow::Error {
    anyhow::Error::new(Interrupted)
}

/// Return whether `error` (or any source in its chain) is [`Interrupted`].
pub fn is_interrupted(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Interrupted>())
}

/// Await `fut`, returning `Err(Interrupted)` promptly if `shutdown` triggers.
pub async fn race_cancel<T, F>(shutdown: &ShutdownSignal, fut: F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    shutdown.check_cancelled()?;
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => Err(interrupted_error()),
        res = fut => res,
    }
}

/// Return the host-only `$MSB_HOME/agents` state directory.
pub fn agents_dir(local: &LocalContext) -> PathBuf {
    local.config().home().join("agents")
}

/// Return the per-agent template build/update lock path.
pub fn template_lock_path(agents_dir: &Path, agent: AgentKind) -> PathBuf {
    agents_dir
        .join("locks")
        .join(format!("template-{}.lock", agent.as_str()))
}

/// Return the per-`(sandbox, session)` turn serialization lock path.
pub fn session_lock_path(agents_dir: &Path, sandbox: &str, session: &str) -> PathBuf {
    let sbx_hash = stable_hash_path(Path::new(sandbox));
    let session_hash = stable_hash_path(Path::new(session));
    agents_dir
        .join("locks")
        .join(format!("session-{sbx_hash}-{session_hash}.lock"))
}

/// Return the host-only JSON file path for a sandbox's stored sessions.
pub fn session_file_path(agents_dir: &Path, sandbox: &str) -> anyhow::Result<PathBuf> {
    let key = validate_sandbox_key(sandbox)?;
    Ok(agents_dir.join("sessions").join(format!("{key}.json")))
}

/// Validate a user-chosen session name (`--session`).
pub fn validate_session_name(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!name.is_empty(), "session name cannot be empty");
    anyhow::ensure!(
        name.len() <= MAX_SESSION_NAME_LEN,
        "session name `{name}` is too long (maximum {MAX_SESSION_NAME_LEN} characters)"
    );
    anyhow::ensure!(
        !name.starts_with('-') && !name.starts_with('.'),
        "session name `{name}` cannot start with `-` or `.`"
    );
    anyhow::ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "session name `{name}` must contain only ASCII letters, digits, `.`, `_`, or `-`"
    );
    Ok(())
}

/// Validate an untrusted agent-returned session or conversation ID.
///
/// Must match `[A-Za-z0-9._-]{1,128}` and must not begin with `-` so it can never be
/// interpreted as a CLI flag when passed back to the agent.
pub fn validate_agent_session_id(id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!id.is_empty(), "agent session id cannot be empty");
    anyhow::ensure!(
        id.len() <= MAX_AGENT_SESSION_ID_LEN,
        "agent session id exceeds maximum length of {MAX_AGENT_SESSION_ID_LEN} characters"
    );
    anyhow::ensure!(
        !id.starts_with('-'),
        "agent session id cannot start with `-`"
    );
    anyhow::ensure!(
        id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "agent session id contains disallowed characters (expected [A-Za-z0-9._-])"
    );
    Ok(())
}

/// Load stored sessions for `sandbox`, returning an empty record if the file does not exist.
///
/// Rejects symlinks at the session file path.
pub fn load_sessions(agents_dir: &Path, sandbox: &str) -> anyhow::Result<SandboxSessions> {
    let path = session_file_path(agents_dir, sandbox)?;
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SandboxSessions::default());
        }
        Err(error) => {
            return Err(anyhow::anyhow!(
                "failed to stat session store {}: {error}",
                path.display()
            ));
        }
    };
    anyhow::ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "refusing to read non-regular session store file {}",
        path.display()
    );

    let raw = fs::read_to_string(&path).map_err(|error| {
        anyhow::anyhow!("failed to read session store {}: {error}", path.display())
    })?;
    let parsed: SandboxSessions = serde_json::from_str(&raw).map_err(|error| {
        anyhow::anyhow!("failed to parse session store {}: {error}", path.display())
    })?;

    for (name, entry) in &parsed.sessions {
        validate_session_name(name).map_err(|error| {
            anyhow::anyhow!("invalid session name in {}: {error}", path.display())
        })?;
        validate_agent_session_id(&entry.agent_session_id).map_err(|error| {
            anyhow::anyhow!(
                "invalid stored agent session id for `{name}` in {}: {error}",
                path.display()
            )
        })?;
    }

    Ok(parsed)
}

/// Look up the stored agent session ID for `(sandbox, session_name)`.
pub fn get_session_id(
    agents_dir: &Path,
    sandbox: &str,
    session_name: &str,
) -> anyhow::Result<Option<String>> {
    validate_session_name(session_name)?;
    let store = load_sessions(agents_dir, sandbox)?;
    Ok(store
        .sessions
        .get(session_name)
        .map(|entry| entry.agent_session_id.clone()))
}

/// Persist the mapping `(sandbox, session_name) -> agent_session_id` atomically on the host.
pub fn save_session(
    agents_dir: &Path,
    sandbox: &str,
    agent: AgentKind,
    session_name: &str,
    agent_session_id: &str,
) -> anyhow::Result<()> {
    validate_session_name(session_name)?;
    validate_agent_session_id(agent_session_id)?;

    let sessions_dir = agents_dir.join("sessions");
    ensure_private_dir(&sessions_dir)?;
    let key = validate_sandbox_key(sandbox)?;
    let meta_lock_path = agents_dir.join("locks").join(format!("meta-{key}.lock"));
    let lock_file = open_prepared_lock_file(&meta_lock_path)?;
    lock_exclusive(&lock_file).map_err(|error| {
        anyhow::anyhow!(
            "failed to lock session metadata {}: {error}",
            meta_lock_path.display()
        )
    })?;

    let result = (|| -> anyhow::Result<()> {
        let mut store = load_sessions(agents_dir, sandbox)?;
        store.version = SESSION_SCHEMA_VERSION;
        store.sandbox = sandbox.to_string();
        store.agent = agent.as_str().to_string();
        store.sessions.insert(
            session_name.to_string(),
            StoredSession {
                agent_session_id: agent_session_id.to_string(),
                updated_at: Utc::now().to_rfc3339(),
            },
        );
        if session_name.starts_with(DISCUSS_SESSION_PREFIX) {
            prune_discuss_sessions(&mut store.sessions, MAX_RETAINED_DISCUSS_SESSIONS);
        }

        let target = sessions_dir.join(format!("{key}.json"));
        let tmp = sessions_dir.join(format!(
            ".{key}.tmp.{}.{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut encoded = serde_json::to_string_pretty(&store)?;
        encoded.push('\n');

        let write_result = (|| -> std::io::Result<()> {
            let mut file = open_private_new_file(&tmp)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &target)?;
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(anyhow::anyhow!(
                "failed to write session store {}: {error}",
                target.display()
            ));
        }
        Ok(())
    })();

    let _ = unlock(&lock_file);
    result
}

/// Delete stored sessions for `sandbox` (used by `--fresh` and `msb agent rm`).
pub fn remove_sandbox_sessions(agents_dir: &Path, sandbox: &str) -> anyhow::Result<()> {
    let path = session_file_path(agents_dir, sandbox)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(anyhow::anyhow!(
            "failed to remove session store {}: {error}",
            path.display()
        )),
    }
}

/// Best-effort sorted list of stored session names for `sandbox`.
pub fn list_session_names(agents_dir: &Path, sandbox: &str) -> Vec<String> {
    load_sessions(agents_dir, sandbox)
        .map(|store| store.sessions.into_keys().collect())
        .unwrap_or_default()
}

/// Strip terminal escape sequences and control characters from untrusted guest output.
///
/// Removes CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC sequences, 8-bit C1 controls, and C0 controls
/// other than `\n` and `\t` (including `\r`, BEL, and backspace).
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                // CSI: ESC [ params intermediates final(0x40..=0x7e)
                Some('[') => {
                    chars.next();
                    consume_csi(&mut chars);
                }
                // OSC: ESC ] ... (BEL or ST)
                Some(']') => {
                    chars.next();
                    consume_osc(&mut chars);
                }
                // DCS (P), SOS (X), PM (^), APC (_): ... ST
                Some('P' | 'X' | '^' | '_') => {
                    chars.next();
                    consume_string_until_st(&mut chars);
                }
                // 2-byte ESC sequence (e.g. ESC c, ESC ( B, ESC 7)
                Some(next) if ('\x20'..='\x7e').contains(&next) => {
                    chars.next();
                    // Character-set designation sequences have one extra final byte.
                    if matches!(next, '(' | ')' | '*' | '+' | '-' | '.' | '/' | '#') {
                        chars.next();
                    }
                }
                _ => {}
            },
            // 8-bit C1 CSI
            '\u{009b}' => consume_csi(&mut chars),
            // 8-bit C1 OSC
            '\u{009d}' => consume_osc(&mut chars),
            // 8-bit C1 DCS/SOS/PM/APC
            '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                consume_string_until_st(&mut chars);
            }
            // Keep safe whitespace: newline and horizontal tab.
            '\n' | '\t' => out.push(ch),
            // Drop all other C0 controls (including \r, BEL, BS) and DEL and remaining C1.
            '\x00'..='\x1f' | '\x7f' | '\u{0080}'..='\u{009f}' => {}
            _ => out.push(ch),
        }
    }

    out
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn consume_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for ch in chars.by_ref() {
        if ('@'..='~').contains(&ch) {
            break;
        }
    }
}

fn consume_osc(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        if ch == '\x07' || ch == '\u{009c}' {
            break;
        }
        if ch == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

fn consume_string_until_st(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        if ch == '\u{009c}' {
            break;
        }
        if ch == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

fn prune_discuss_sessions(sessions: &mut BTreeMap<String, StoredSession>, keep: usize) {
    let mut discuss_keys: Vec<(String, String)> = sessions
        .iter()
        .filter(|(name, _)| name.starts_with(DISCUSS_SESSION_PREFIX))
        .map(|(name, entry)| (entry.updated_at.clone(), name.clone()))
        .collect();
    if discuss_keys.len() <= keep {
        return;
    }
    discuss_keys.sort_by(|a, b| b.cmp(a));
    for (_, key) in discuss_keys.into_iter().skip(keep) {
        sessions.remove(&key);
    }
}

fn validate_sandbox_key(sandbox: &str) -> anyhow::Result<&str> {
    anyhow::ensure!(
        !sandbox.is_empty()
            && !sandbox.contains('/')
            && !sandbox.contains('\\')
            && sandbox != "."
            && sandbox != ".."
            && !sandbox.contains(".."),
        "invalid sandbox name for session store: `{sandbox}`"
    );
    Ok(sandbox)
}

fn open_prepared_lock_file(path: &Path) -> anyhow::Result<File> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    open_lock_file(path)
        .map_err(|error| anyhow::anyhow!("failed to open lock file {}: {error}", path.display()))
}

fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir).map_err(|error| {
        anyhow::anyhow!("failed to create directory {}: {error}", dir.display())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn open_private_new_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_session_names_and_agent_session_ids() {
        for ok in ["main", "review-1", "a.b_c", "A9"] {
            assert!(validate_session_name(ok).is_ok(), "{ok}");
            assert!(validate_agent_session_id(ok).is_ok(), "{ok}");
        }

        let max_id = "x".repeat(MAX_AGENT_SESSION_ID_LEN);
        assert!(validate_agent_session_id(&max_id).is_ok());

        let too_long_id = "x".repeat(MAX_AGENT_SESSION_ID_LEN + 1);
        for bad in [
            "",
            "-leading-dash",
            "has space",
            "a/b",
            "a:b",
            "bad\0id",
            too_long_id.as_str(),
        ] {
            assert!(
                validate_agent_session_id(bad).is_err(),
                "expected id rejection for {bad:?}"
            );
        }

        for bad_name in ["", "-dash", ".hidden", "has space", "a/b"] {
            assert!(
                validate_session_name(bad_name).is_err(),
                "expected session name rejection for {bad_name:?}"
            );
        }
    }

    #[test]
    fn session_store_round_trips_and_removes_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("agents");

        assert_eq!(get_session_id(&agents, "sbx-1", "main").unwrap(), None);
        assert!(list_session_names(&agents, "sbx-1").is_empty());

        save_session(&agents, "sbx-1", AgentKind::Claude, "main", "sess-aaa").unwrap();
        save_session(&agents, "sbx-1", AgentKind::Claude, "alt", "sess-bbb").unwrap();
        assert_eq!(
            get_session_id(&agents, "sbx-1", "main").unwrap().as_deref(),
            Some("sess-aaa")
        );
        assert_eq!(
            list_session_names(&agents, "sbx-1"),
            vec!["alt".to_string(), "main".to_string()]
        );

        save_session(&agents, "sbx-1", AgentKind::Claude, "main", "sess-ccc").unwrap();
        assert_eq!(
            get_session_id(&agents, "sbx-1", "main").unwrap().as_deref(),
            Some("sess-ccc")
        );

        assert!(save_session(&agents, "sbx-1", AgentKind::Claude, "main", "-bad").is_err());
        assert!(session_file_path(&agents, "../escape").is_err());

        remove_sandbox_sessions(&agents, "sbx-1").unwrap();
        remove_sandbox_sessions(&agents, "sbx-1").unwrap();
        assert_eq!(get_session_id(&agents, "sbx-1", "main").unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn load_sessions_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("agents");
        let sessions_dir = agents.join("sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let target = dir.path().join("outside.json");
        fs::write(
            &target,
            r#"{"version":1,"sandbox":"s","agent":"claude","sessions":{}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, sessions_dir.join("s.json")).unwrap();

        assert!(load_sessions(&agents, "s").is_err());
    }

    #[tokio::test]
    async fn host_lock_serializes_exclusive_vs_shared() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("locks").join("template-shell.lock");

        let first = HostLockGuard::try_acquire_exclusive(lock_path.clone())
            .await
            .unwrap()
            .expect("first lock should succeed");
        assert!(
            HostLockGuard::try_acquire_exclusive(lock_path.clone())
                .await
                .unwrap()
                .is_none()
        );
        drop(first);

        let shared = HostLockGuard::acquire_shared(lock_path.clone())
            .await
            .unwrap();
        assert!(
            HostLockGuard::try_acquire_shared(lock_path.clone())
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            HostLockGuard::try_acquire_exclusive(lock_path.clone())
                .await
                .unwrap()
                .is_none()
        );
        drop(shared);

        let excl = HostLockGuard::try_acquire_exclusive(lock_path.clone())
            .await
            .unwrap()
            .expect("exclusive lock should succeed after shared dropped");
        assert!(
            HostLockGuard::try_acquire_shared(lock_path)
                .await
                .unwrap()
                .is_none()
        );
        drop(excl);
    }

    #[test]
    fn prunes_oldest_discuss_sessions_while_keeping_named_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("agents");
        save_session(&agents, "sbx-1", AgentKind::Claude, "main", "sid-main").unwrap();
        for i in 1..=8 {
            save_session(
                &agents,
                "sbx-1",
                AgentKind::Claude,
                &format!("discuss-100{i}-abcd-a"),
                &format!("sid-d{i}"),
            )
            .unwrap();
        }

        let names = list_session_names(&agents, "sbx-1");
        assert!(names.contains(&"main".to_string()));
        let discuss: Vec<&String> = names
            .iter()
            .filter(|n| n.starts_with(DISCUSS_SESSION_PREFIX))
            .collect();
        assert_eq!(discuss.len(), MAX_RETAINED_DISCUSS_SESSIONS);
        assert!(names.contains(&"discuss-1008-abcd-a".to_string()));
        assert!(!names.contains(&"discuss-1001-abcd-a".to_string()));
    }

    #[tokio::test]
    async fn shutdown_signal_latches_across_multiple_waits() {
        let (tx, signal) = ShutdownSignal::channel();
        assert!(!signal.is_triggered());
        assert!(signal.check_cancelled().is_ok());
        tx.send(true).unwrap();
        assert!(signal.is_triggered());
        assert!(is_interrupted(&signal.check_cancelled().unwrap_err()));
        signal.cancelled().await;
        signal.cancelled().await;
    }

    #[tokio::test]
    async fn race_cancel_and_is_interrupted_handle_wrapped_errors() {
        let wrapped = interrupted_error().context("during setup");
        assert!(is_interrupted(&wrapped));
        assert!(!is_interrupted(&anyhow::anyhow!("other error")));

        let (tx, signal) = ShutdownSignal::channel();
        let pending = std::future::pending::<anyhow::Result<()>>();
        let trigger = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let _ = tx.send(true);
        });
        let res = race_cancel(&signal, pending).await;
        trigger.await.unwrap();
        assert!(is_interrupted(&res.unwrap_err()));

        // Pre-triggered signal cancels immediately even when fut is ready.
        let res_ready = race_cancel(&signal, async { Ok::<_, anyhow::Error>(42) }).await;
        assert!(is_interrupted(&res_ready.unwrap_err()));
    }

    #[test]
    fn sanitize_terminal_text_strips_control_sequences_and_preserves_text() {
        let raw = "ok\x1b[31mred\x1b[0m\x1b]0;evil title\x07!\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\\x1bP1$q\x1b\\\u{009b}2J\rFAKE\x08\tline2\n🚀";
        assert_eq!(sanitize_terminal_text(raw), "okred!linkFAKE\tline2\n🚀");
    }
}
