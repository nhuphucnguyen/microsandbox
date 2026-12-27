//! `msb agent send` — send one synchronous headless turn to an agent sandbox.

use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::time::Duration;

use clap::Args;
use microsandbox::sandbox::Sandbox;
use microsandbox::sandbox::exec::ExecEvent;
use serde::Serialize;

use crate::commands::common;
use crate::ui::{self, OutputFormat};

use super::profile::{
    AGENT_USER, AgentAddress, AgentKind, headless_turn_command, looks_like_unknown_session,
    parse_turn_output,
};
use super::run::{EnsureSandboxOptions, ReattachMode, ensure_agent_sandbox};
use super::state::{self, HostLockGuard, ShutdownSignal};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum UTF-8 byte length accepted for a single message or discussion topic (64 KiB).
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Maximum buffered stdout bytes read from an untrusted guest agent turn (4 MiB).
pub const MAX_GUEST_STDOUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum buffered stderr bytes read from an untrusted guest agent turn (256 KiB).
pub const MAX_GUEST_STDERR_BYTES: usize = 256 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Arguments for `msb agent send`.
#[derive(Debug, Args)]
pub struct SendArgs {
    /// Target agent address (`<agent>` or `<agent>:<name>`).
    pub agent: AgentAddress,

    /// Prompt text to send (reads from stdin when omitted).
    pub message: Option<String>,

    /// Workspace directory (defaults to current directory).
    #[arg(long, value_name = "PATH")]
    pub dir: Option<String>,

    /// User-chosen session name mapped to the agent's internal session ID on the host.
    #[arg(long, default_value = "main")]
    pub session: String,

    /// Start a fresh agent session instead of resuming the stored one.
    #[arg(long)]
    pub new_session: bool,

    /// Mount the primary workspace read-only (checked against existing sandboxes).
    #[arg(long)]
    pub read_only: bool,

    /// Pass the agent's auto-approve flag for this turn.
    #[arg(long)]
    pub yolo: bool,

    /// Bind the stored `github` credential (`GH_TOKEN` and `GITHUB_TOKEN`).
    #[arg(long)]
    pub github: bool,

    /// Output format (json).
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub format: Option<OutputFormat>,

    /// Time limit for this turn (e.g. `2m`, `300s`).
    #[arg(short = 't', long, value_name = "DUR")]
    pub timeout: Option<String>,

    /// Explicit literal sandbox name override (cannot be combined with `:alias`).
    #[arg(short = 'n', long)]
    pub name: Option<String>,

    /// Number of virtual CPUs when creating a new sandbox.
    #[arg(short = 'c', long)]
    pub cpus: Option<u8>,

    /// Memory limit when creating a new sandbox (e.g. `2G`, `4G`).
    #[arg(short, long)]
    pub memory: Option<String>,

    /// Idle timeout when creating a new sandbox (default: `30m`).
    #[arg(long)]
    pub idle_timeout: Option<String>,

    /// Suppress status output on stderr.
    #[arg(short, long)]
    pub quiet: bool,
}

/// Parameters for executing a single locked headless agent turn.
pub struct TurnRequest<'a> {
    /// Connected agent sandbox.
    pub sandbox: &'a Sandbox,

    /// Sandbox name.
    pub sandbox_name: &'a str,

    /// Agent address (`<kind>` or `<kind>:<alias>`).
    pub address: &'a AgentAddress,

    /// Guest working directory.
    pub workdir: &'a str,

    /// Actual read-only state of the sandbox's primary workspace mount.
    pub read_only: bool,

    /// Host-only `$MSB_HOME/agents` directory.
    pub agents_dir: &'a Path,

    /// User-chosen session name.
    pub session: &'a str,

    /// Force a fresh agent session instead of resuming.
    pub new_session: bool,

    /// Message text to deliver.
    pub message: &'a str,

    /// Pass the agent's auto-approve flag.
    pub yolo: bool,

    /// Optional per-turn timeout.
    pub timeout: Option<Duration>,

    /// Long-lived Ctrl-C listener shared across the command.
    pub shutdown: &'a ShutdownSignal,

    /// Suppress status notices on stderr.
    pub quiet: bool,

    /// True when stdout carries JSON (keep stderr quiet unless error).
    pub json_output: bool,
}

/// Outcome of executing one headless agent turn.
pub enum TurnOutcome {
    /// Turn finished cleanly with a parsed reply.
    Completed(TurnResult),

    /// Turn was interrupted by Ctrl-C after requesting guest process kill.
    Interrupted,
}

/// Structured result of a completed agent turn.
#[derive(Debug, Clone, Serialize)]
pub struct TurnResult {
    /// Marks guest-originated content as untrusted data.
    pub untrusted: bool,

    /// Sandbox name that produced this reply.
    pub sandbox: String,

    /// Agent address (`<kind>` or `<kind>:<alias>`).
    pub address: String,

    /// Agent kind (`claude`, `opencode`, `agy`).
    pub agent: String,

    /// User-chosen session name on the host.
    pub session: String,

    /// Validated in-guest agent session/conversation ID, if returned or resumed.
    pub session_id: Option<String>,

    /// Session ID returned specifically by this turn (used to detect missing IDs).
    #[serde(skip)]
    pub returned_session_id: Option<String>,

    /// Guest process exit code.
    pub exit_code: i32,

    /// Reply text returned by the agent.
    pub reply: String,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute `msb agent send`.
pub async fn run_send(args: SendArgs) -> anyhow::Result<()> {
    let agent = args.agent.kind();
    if agent == AgentKind::Shell {
        anyhow::bail!(
            "`shell` is not a conversational agent; use `claude`, `opencode`, or `agy` (or run commands with `msb exec`)"
        );
    }
    state::validate_session_name(&args.session)?;

    let message = read_message(args.message.as_deref())?;
    let timeout = match args.timeout.as_deref() {
        Some(raw) => Some(Duration::from_secs(common::parse_duration_secs(raw)?)),
        None => None,
    };

    let paths: Vec<String> = match args.dir.as_deref() {
        Some(dir) => vec![dir.to_string()],
        None => Vec::new(),
    };
    let json_output = args.format == Some(OutputFormat::Json);
    let quiet = args.quiet || json_output;
    let shutdown = ShutdownSignal::install();

    let ensured = match ensure_agent_sandbox(EnsureSandboxOptions {
        address: &args.agent,
        paths: &paths,
        name: args.name.as_deref(),
        cpus: args.cpus,
        memory: args.memory.as_deref(),
        idle_timeout: args.idle_timeout.as_deref(),
        mirror_path: false,
        read_only: args.read_only,
        github: args.github,
        fresh: false,
        yes: false,
        quiet,
        warn_ignored_flags: !quiet,
        reattach_mode: ReattachMode::ExistingAsCreated,
        shutdown: &shutdown,
    })
    .await
    {
        Ok(ensured) => ensured,
        Err(error) if state::is_interrupted(&error) => {
            if !args.quiet {
                eprintln!("Interrupted.");
            }
            std::process::exit(130);
        }
        Err(error) => return Err(error),
    };

    let context = common::selected_context()?;
    let local = context
        .as_local()
        .ok_or_else(|| anyhow::anyhow!("`msb agent send` requires the local backend"))?;
    let agents_dir = state::agents_dir(local);

    match execute_turn(TurnRequest {
        sandbox: &ensured.sandbox,
        sandbox_name: &ensured.name,
        address: &args.agent,
        workdir: &ensured.effective_workdir,
        read_only: ensured.effective_read_only,
        agents_dir: &agents_dir,
        session: &args.session,
        new_session: args.new_session,
        message: &message,
        yolo: args.yolo,
        timeout,
        shutdown: &shutdown,
        quiet,
        json_output,
    })
    .await?
    {
        TurnOutcome::Interrupted => {
            if !args.quiet {
                eprintln!("Interrupted.");
            }
            std::process::exit(130);
        }
        TurnOutcome::Completed(result) => {
            if result.returned_session_id.is_none() && !args.quiet && !json_output {
                ui::warn(&format!(
                    "`{}` did not return a session id; follow-up turns on session `{}` may start a new conversation",
                    args.agent, args.session
                ));
            }
            if json_output {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                let text = if io::stdout().is_terminal() {
                    state::sanitize_terminal_text(&result.reply)
                } else {
                    result.reply
                };
                let mut stdout = io::stdout().lock();
                stdout.write_all(text.as_bytes())?;
                if !text.ends_with('\n') {
                    stdout.write_all(b"\n")?;
                }
                stdout.flush()?;
            }
            Ok(())
        }
    }
}

/// Execute one turn against `req.sandbox` under the per-`(sandbox, session)` host lock.
pub async fn execute_turn(req: TurnRequest<'_>) -> anyhow::Result<TurnOutcome> {
    let agent = req.address.kind();
    if agent == AgentKind::Shell {
        anyhow::bail!("`shell` is not a conversational agent");
    }
    state::validate_session_name(req.session)?;
    validate_message_text(req.message)?;

    if req.shutdown.is_triggered() {
        return Ok(TurnOutcome::Interrupted);
    }

    let lock_path = state::session_lock_path(req.agents_dir, req.sandbox_name, req.session);
    let _turn_lock = match HostLockGuard::try_acquire_exclusive(lock_path.clone()).await? {
        Some(guard) => guard,
        None => {
            if !req.quiet && !req.json_output {
                eprintln!(
                    "Waiting for an earlier turn on `{}` session `{}` to finish...",
                    req.address, req.session
                );
            }
            let wait = HostLockGuard::acquire_exclusive(lock_path);
            tokio::select! {
                res = wait => res?,
                _ = req.shutdown.cancelled() => return Ok(TurnOutcome::Interrupted),
            }
        }
    };

    if req.shutdown.is_triggered() {
        return Ok(TurnOutcome::Interrupted);
    }

    let resume_id = if req.new_session {
        None
    } else {
        state::get_session_id(req.agents_dir, req.sandbox_name, req.session)?
    };
    let (cmd, argv) = headless_turn_command(agent, req.message, resume_id.as_deref(), req.yolo)?;

    if !req.quiet && !req.json_output {
        let access = if req.read_only {
            "read-only"
        } else {
            "read-write"
        };
        eprintln!(
            "Sending turn to `{}` ({access}, session `{}`)...",
            req.address, req.session
        );
    }

    let mut handle = req
        .sandbox
        .exec_stream_with(&cmd, |e| {
            e.args(argv)
                .user(AGENT_USER)
                .cwd(req.workdir)
                .stdin_bytes(Vec::new())
        })
        .await?;

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut stderr_truncated = false;
    let deadline = req.timeout.map(|d| tokio::time::Instant::now() + d);

    let exit_code = loop {
        let next_event = async {
            match deadline {
                Some(dl) => match tokio::time::timeout_at(dl, handle.recv()).await {
                    Ok(ev) => Ok(ev),
                    Err(_) => Err(true),
                },
                None => Ok(handle.recv().await),
            }
        };

        let event = tokio::select! {
            _ = req.shutdown.cancelled() => {
                let _ = handle.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(3), handle.collect()).await;
                return Ok(TurnOutcome::Interrupted);
            }
            res = next_event => match res {
                Ok(ev) => ev,
                Err(_timed_out) => {
                    let _ = handle.kill().await;
                    let _ = tokio::time::timeout(Duration::from_secs(3), handle.collect()).await;
                    let secs = req.timeout.unwrap_or_default().as_secs();
                    anyhow::bail!(
                        "agent `{}` timed out after {secs}s (session `{}`)",
                        req.address,
                        req.session
                    );
                }
            }
        };

        let Some(event) = event else {
            anyhow::bail!("agent `{}` exec ended without an exit event", req.address);
        };

        match event {
            ExecEvent::Stdout(chunk) => {
                if stdout_buf.len().saturating_add(chunk.len()) > MAX_GUEST_STDOUT_BYTES {
                    let _ = handle.kill().await;
                    let _ = tokio::time::timeout(Duration::from_secs(3), handle.collect()).await;
                    anyhow::bail!(
                        "agent `{}` stdout exceeded {MAX_GUEST_STDOUT_BYTES} bytes",
                        req.address
                    );
                }
                stdout_buf.extend_from_slice(&chunk);
            }
            ExecEvent::Stderr(chunk) => {
                if stderr_buf.len() < MAX_GUEST_STDERR_BYTES {
                    let remaining = MAX_GUEST_STDERR_BYTES - stderr_buf.len();
                    let take = chunk.len().min(remaining);
                    stderr_buf.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        stderr_truncated = true;
                    }
                } else {
                    stderr_truncated = true;
                }
            }
            ExecEvent::Exited { code } => break code,
            ExecEvent::Failed(payload) => {
                return Err(microsandbox::MicrosandboxError::ExecFailed(payload).into());
            }
            ExecEvent::StdinError(_) | ExecEvent::Started { .. } => {}
        }
    };

    let stdout_str = String::from_utf8_lossy(&stdout_buf);
    let stderr_str = String::from_utf8_lossy(&stderr_buf);
    let stderr_clean = state::sanitize_terminal_text(stderr_str.trim());
    let stderr_suffix = if stderr_truncated {
        " (stderr truncated)"
    } else {
        ""
    };

    let parsed = match parse_turn_output(agent, &stdout_str) {
        Ok(parsed) => parsed,
        Err(parse_err) => {
            if exit_code != 0 {
                let diag = if !stderr_clean.is_empty() {
                    format!("{stderr_clean}{stderr_suffix}")
                } else {
                    state::sanitize_terminal_text(stdout_str.trim())
                };
                if resume_id.is_some()
                    && looks_like_unknown_session(&format!("{diag}\n{stdout_str}"))
                {
                    anyhow::bail!(
                        "stored session `{}` for `{}` is no longer known by {agent}; re-run with `--new-session` ({diag})",
                        req.session,
                        req.address
                    );
                }
                if resume_id.is_some() {
                    anyhow::bail!(
                        "agent `{}` exited with code {exit_code}: {diag} (if session `{}` expired, re-run with `--new-session`)",
                        req.address,
                        req.session
                    );
                }
                anyhow::bail!(
                    "agent `{}` exited with code {exit_code}: {diag}",
                    req.address
                );
            }
            return Err(parse_err);
        }
    };

    if exit_code != 0 || parsed.is_error {
        let diag = if !parsed.reply.trim().is_empty() {
            state::sanitize_terminal_text(parsed.reply.trim())
        } else if !stderr_clean.is_empty() {
            format!("{stderr_clean}{stderr_suffix}")
        } else {
            format!("exit code {exit_code}")
        };
        if resume_id.is_some() && looks_like_unknown_session(&format!("{diag}\n{stderr_clean}")) {
            anyhow::bail!(
                "stored session `{}` for `{}` is no longer known by {agent}; re-run with `--new-session` ({diag})",
                req.session,
                req.address
            );
        }
        if resume_id.is_some() {
            anyhow::bail!(
                "agent `{}` failed: {diag} (if session `{}` is no longer valid, re-run with `--new-session`)",
                req.address,
                req.session
            );
        }
        anyhow::bail!("agent `{}` failed: {diag}", req.address);
    }

    validate_turn_reply(&parsed.reply, req.address)?;

    let returned_session_id = parsed.session_id.clone();
    let persisted_session_id = match parsed.session_id {
        Some(sid) => {
            state::save_session(req.agents_dir, req.sandbox_name, agent, req.session, &sid)?;
            Some(sid)
        }
        None => resume_id,
    };

    Ok(TurnOutcome::Completed(TurnResult {
        untrusted: true,
        sandbox: req.sandbox_name.to_string(),
        address: req.address.to_string(),
        agent: agent.as_str().to_string(),
        session: req.session.to_string(),
        session_id: persisted_session_id,
        returned_session_id,
        exit_code,
        reply: parsed.reply,
    }))
}

/// Reject empty or whitespace-only replies so silent failures are never relayed.
pub fn validate_turn_reply(reply: &str, address: &AgentAddress) -> anyhow::Result<()> {
    anyhow::ensure!(
        !reply.trim().is_empty(),
        "agent `{address}` returned an empty reply"
    );
    Ok(())
}

/// Validate message text is non-empty and within [`MAX_MESSAGE_BYTES`].
pub fn validate_message_text(message: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!message.trim().is_empty(), "message cannot be empty");
    anyhow::ensure!(
        message.len() <= MAX_MESSAGE_BYTES,
        "message exceeds maximum size of {MAX_MESSAGE_BYTES} bytes (got {} bytes)",
        message.len()
    );
    Ok(())
}

/// Read message from the positional argument or bounded stdin.
pub fn read_message(positional: Option<&str>) -> anyhow::Result<String> {
    if let Some(msg) = positional {
        validate_message_text(msg)?;
        return Ok(msg.to_string());
    }
    if io::stdin().is_terminal() {
        anyhow::bail!("missing message; pass it as an argument or pipe it on stdin");
    }
    read_bounded_stdin(&mut io::stdin().lock(), MAX_MESSAGE_BYTES)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn read_bounded_stdin<R: Read>(reader: &mut R, max_bytes: usize) -> anyhow::Result<String> {
    let mut buf = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|error| anyhow::anyhow!("failed to read message from stdin: {error}"))?;
    anyhow::ensure!(
        buf.len() <= max_bytes,
        "message from stdin exceeds maximum size of {max_bytes} bytes"
    );
    let text = String::from_utf8(buf)
        .map_err(|error| anyhow::anyhow!("message from stdin must be valid UTF-8: {error}"))?;
    validate_message_text(&text)?;
    Ok(text)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_stdin_validates_empty_exact_and_oversized() {
        let mut ok = io::Cursor::new(b"hello world");
        assert_eq!(read_bounded_stdin(&mut ok, 32).unwrap(), "hello world");

        let exact = vec![b'a'; 16];
        let mut exact_reader = io::Cursor::new(exact);
        assert_eq!(read_bounded_stdin(&mut exact_reader, 16).unwrap().len(), 16);

        let too_big = vec![b'a'; 17];
        let mut big_reader = io::Cursor::new(too_big);
        assert!(read_bounded_stdin(&mut big_reader, 16).is_err());

        let mut empty = io::Cursor::new(b"   \n\t ");
        assert!(read_bounded_stdin(&mut empty, 16).is_err());

        let mut bad_utf8 = io::Cursor::new(&[0xff, 0xfe]);
        assert!(read_bounded_stdin(&mut bad_utf8, 16).is_err());
    }

    #[test]
    fn turn_result_json_marks_reply_untrusted() {
        let result = TurnResult {
            untrusted: true,
            sandbox: "agent-claude-app-12345678".to_string(),
            address: "claude".to_string(),
            agent: "claude".to_string(),
            session: "main".to_string(),
            session_id: Some("sid-1".to_string()),
            returned_session_id: Some("sid-1".to_string()),
            exit_code: 0,
            reply: "ok".to_string(),
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["untrusted"], true);
        assert_eq!(value["session_id"], "sid-1");
        assert_eq!(value["reply"], "ok");
        assert!(value.get("returned_session_id").is_none());
    }

    #[test]
    fn validate_turn_reply_rejects_empty_and_whitespace() {
        let addr: AgentAddress = "claude".parse().unwrap();
        assert!(validate_turn_reply("", &addr).is_err());
        assert!(validate_turn_reply("   \n\t ", &addr).is_err());
        assert!(validate_turn_reply("ok", &addr).is_ok());
    }

    #[test]
    fn validate_message_text_accepts_leading_dash_and_bounds_size() {
        assert!(validate_message_text("--not-a-flag").is_ok());
        assert!(validate_message_text("").is_err());
        assert!(validate_message_text(&"x".repeat(MAX_MESSAGE_BYTES + 1)).is_err());
    }
}
