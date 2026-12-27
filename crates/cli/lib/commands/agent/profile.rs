//! Built-in agent profiles and provider secret specifications.

use std::fmt;
use std::str::FromStr;

use clap::ValueEnum;
use microsandbox::HostSecretStore;

use crate::ui;

use super::state;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default guest UID for the unprivileged agent user.
pub const AGENT_UID: u32 = 1000;

/// Default guest GID for the unprivileged agent user.
pub const AGENT_GID: u32 = 1000;

/// Default guest username for running agents.
pub const AGENT_USER: &str = "agent";

/// Default guest home directory for the agent user.
pub const AGENT_HOME: &str = "/home/agent";

/// Default guest `PATH` containing official installer locations.
pub const AGENT_PATH: &str = "/home/agent/.local/bin:/home/agent/.opencode/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Base OCI image used to construct agent template snapshots.
pub const BASE_IMAGE: &str = "debian:bookworm-slim";

/// Default root disk capacity (MiB) for agent template snapshots.
pub const DEFAULT_ROOT_DISK_MIB: u32 = 6144;

/// Default vCPU count for agent sandboxes.
pub const DEFAULT_CPUS: u8 = 2;

/// Default memory capacity (MiB) for template builds.
pub const TEMPLATE_MEMORY_MIB: u32 = 2048;

/// Maximum length for the alias portion of an agent address (`<kind>:<alias>`).
pub const MAX_ALIAS_LEN: usize = 32;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Built-in AI coding agent profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
pub enum AgentKind {
    /// Anthropic's Claude Code CLI.
    Claude,

    /// OpenCode terminal agent.
    Opencode,

    /// Google Antigravity CLI (`agy`).
    #[value(alias = "antigravity")]
    Agy,

    /// Plain bash shell in the same unprivileged agent environment.
    Shell,
}

/// Parsed agent address: `<kind>` (project default) or `<kind>:<alias>` (named peer).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AgentAddress {
    /// Built-in agent profile kind.
    pub kind: AgentKind,

    /// Optional per-project alias matching `[a-z0-9-]{1,32}` with no leading `-`.
    pub alias: Option<String>,
}

/// Parsed output from a single headless agent turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTurnOutput {
    /// Text reply returned by the agent.
    pub reply: String,

    /// Validated session/conversation ID returned by the agent, if any.
    pub session_id: Option<String>,

    /// Whether the agent reported an error in its structured output.
    pub is_error: bool,
}

/// Supported host-stored credential providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProviderKind {
    /// Claude subscription token from `claude setup-token`.
    Claude,

    /// Anthropic API key.
    Anthropic,

    /// OpenAI API key.
    Openai,

    /// Google Gemini API key.
    Google,

    /// OpenRouter API key.
    Openrouter,

    /// GitHub personal access token (bound only with `--github`).
    Github,
}

/// Static specification describing one credential provider binding.
#[derive(Debug, Clone, Copy)]
pub struct ProviderSpec {
    /// Provider enum variant.
    pub provider: ProviderKind,

    /// User-owned `HostSecretStore` reference (`agent/<provider>`).
    pub store_ref: &'static str,

    /// Environment variable name(s) exposed inside the guest holding placeholders.
    pub env_vars: &'static [&'static str],

    /// Allowed destination hosts for proxy secret substitution.
    pub allowed_hosts: &'static [&'static str],

    /// HTTP header field allowlist for proxy secret substitution.
    pub header_fields: &'static [&'static str],
}

/// A resolved secret binding ready to apply to a sandbox builder or modify request.
#[derive(Debug, Clone)]
pub struct BoundSecret {
    /// Environment variable name in the guest.
    pub env_var: &'static str,

    /// Host secret-store reference.
    pub store_ref: &'static str,

    /// Allowed destination hosts.
    pub allowed_hosts: &'static [&'static str],

    /// Scoped HTTP header fields.
    pub header_fields: &'static [&'static str],
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl AgentAddress {
    /// Construct a validated agent address.
    pub fn new(kind: AgentKind, alias: Option<String>) -> anyhow::Result<Self> {
        if let Some(ref alias) = alias {
            validate_alias(alias)?;
        }
        Ok(Self { kind, alias })
    }

    /// Return the built-in agent kind.
    pub const fn kind(&self) -> AgentKind {
        self.kind
    }

    /// Return the optional per-project alias.
    pub fn alias(&self) -> Option<&str> {
        self.alias.as_deref()
    }
}

impl FromStr for AgentAddress {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (kind_raw, alias_raw) = match raw.split_once(':') {
            Some((k, a)) => (k, Some(a)),
            None => (raw, None),
        };
        let kind = match kind_raw.to_ascii_lowercase().as_str() {
            "claude" => AgentKind::Claude,
            "opencode" => AgentKind::Opencode,
            "agy" | "antigravity" => AgentKind::Agy,
            "shell" => AgentKind::Shell,
            _ => {
                return Err(format!(
                    "unknown agent `{kind_raw}`; expected one of: claude, opencode, agy (or antigravity), shell (optionally with `:alias`)"
                ));
            }
        };
        let alias = match alias_raw {
            Some(a) => {
                validate_alias(a).map_err(|error| error.to_string())?;
                Some(a.to_string())
            }
            None => None,
        };
        Ok(Self { kind, alias })
    }
}

impl fmt::Display for AgentAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.alias {
            Some(alias) => write!(f, "{}:{alias}", self.kind),
            None => f.write_str(self.kind.as_str()),
        }
    }
}

impl AgentKind {
    /// Stable lowercase identifier used in labels, names, and snapshot groups.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Opencode => "opencode",
            Self::Agy => "agy",
            Self::Shell => "shell",
        }
    }

    /// Snapshot group name prefix for this agent's base template.
    pub fn template_group_prefix(self) -> String {
        format!("msb-agent-base-{}-", self.as_str())
    }

    /// Default memory allocation in MiB.
    pub const fn default_memory_mib(self) -> u32 {
        match self {
            Self::Claude | Self::Agy => 4096,
            Self::Opencode | Self::Shell => 2048,
        }
    }

    /// Default vCPU allocation.
    pub const fn default_cpus(self) -> u8 {
        DEFAULT_CPUS
    }

    /// Shell script executed as root inside the template builder sandbox.
    pub fn install_script(self) -> String {
        let agent_install = match self {
            Self::Claude => {
                "su -s /bin/bash agent -c 'set -e; export PATH=\"/home/agent/.local/bin:$PATH\"; curl -fsSL https://claude.ai/install.sh | bash; claude --version'"
            }
            Self::Opencode => {
                "su -s /bin/bash agent -c 'set -e; export PATH=\"/home/agent/.local/bin:/home/agent/.opencode/bin:$PATH\"; curl -fsSL https://opencode.ai/install | bash; opencode --version'"
            }
            Self::Agy => {
                "su -s /bin/bash agent -c 'set -e; export PATH=\"/home/agent/.local/bin:$PATH\"; curl -fsSL https://antigravity.google/cli/install.sh | bash; agy --version'"
            }
            Self::Shell => "su -s /bin/bash agent -c 'git --version'",
        };

        format!(
            "set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl git ripgrep bash procps
rm -rf /var/lib/apt/lists/*
if ! getent group {AGENT_GID} >/dev/null 2>&1; then
    groupadd --gid {AGENT_GID} {AGENT_USER}
fi
if ! id -u {AGENT_USER} >/dev/null 2>&1; then
    if existing=$(getent passwd {AGENT_UID} | cut -d: -f1) && [ -n \"$existing\" ]; then
        usermod -l {AGENT_USER} -d {AGENT_HOME} -m -s /bin/bash \"$existing\"
    else
        useradd --uid {AGENT_UID} --gid {AGENT_GID} --home-dir {AGENT_HOME} --create-home --shell /bin/bash {AGENT_USER}
    fi
fi
mkdir -p {AGENT_HOME}/.local/bin /workspace
chown {AGENT_UID}:{AGENT_GID} {AGENT_HOME} {AGENT_HOME}/.local {AGENT_HOME}/.local/bin /workspace
{agent_install}
"
        )
    }

    /// Static guest environment variables injected on sandbox creation and launch.
    pub fn static_env(self) -> Vec<(&'static str, &'static str)> {
        let mut envs = vec![
            ("HOME", AGENT_HOME),
            ("USER", AGENT_USER),
            ("PATH", AGENT_PATH),
        ];
        if self == Self::Agy {
            envs.push(("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true"));
            envs.push(("AGY_CLI_DISABLE_AUTO_UPDATE", "true"));
        }
        envs
    }

    /// Build the executable and argv for launching this agent inside the guest.
    pub fn launch_command(self, yolo: bool, extra_args: &[String]) -> (String, Vec<String>) {
        let (cmd, mut args) = match self {
            Self::Claude => {
                let mut args = Vec::new();
                if yolo {
                    args.push("--dangerously-skip-permissions".to_string());
                }
                ("claude".to_string(), args)
            }
            Self::Opencode => {
                let mut args = Vec::new();
                if yolo {
                    // Place `--auto` after `run` when invoked with that subcommand, otherwise at root.
                    if extra_args.first().map(String::as_str) == Some("run") {
                        args.push("run".to_string());
                        args.push("--auto".to_string());
                        args.extend(extra_args[1..].iter().cloned());
                        return ("opencode".to_string(), args);
                    }
                    args.push("--auto".to_string());
                }
                ("opencode".to_string(), args)
            }
            Self::Agy => {
                let mut args = vec!["--no-server".to_string()];
                if yolo {
                    args.push("--dangerously-skip-permissions".to_string());
                }
                ("agy".to_string(), args)
            }
            Self::Shell => ("/bin/bash".to_string(), Vec::new()),
        };

        args.extend(extra_args.iter().cloned());
        (cmd, args)
    }

    /// Primary credential providers associated with this agent profile.
    pub const fn candidate_providers(self) -> &'static [ProviderKind] {
        match self {
            Self::Claude => &[ProviderKind::Claude, ProviderKind::Anthropic],
            Self::Opencode => &[
                ProviderKind::Anthropic,
                ProviderKind::Openai,
                ProviderKind::Google,
                ProviderKind::Openrouter,
            ],
            Self::Agy => &[ProviderKind::Google],
            Self::Shell => &[],
        }
    }
}

impl ProviderKind {
    /// All supported credential providers in display order.
    pub const ALL: &'static [Self] = &[
        Self::Claude,
        Self::Anthropic,
        Self::Openai,
        Self::Google,
        Self::Openrouter,
        Self::Github,
    ];

    /// Stable lowercase provider name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Google => "google",
            Self::Openrouter => "openrouter",
            Self::Github => "github",
        }
    }

    /// Full static specification for this provider.
    pub const fn spec(self) -> ProviderSpec {
        match self {
            Self::Claude => ProviderSpec {
                provider: Self::Claude,
                store_ref: "agent/claude",
                env_vars: &["CLAUDE_CODE_OAUTH_TOKEN"],
                allowed_hosts: &["api.anthropic.com"],
                header_fields: &["authorization"],
            },
            Self::Anthropic => ProviderSpec {
                provider: Self::Anthropic,
                store_ref: "agent/anthropic",
                env_vars: &["ANTHROPIC_API_KEY"],
                allowed_hosts: &["api.anthropic.com"],
                header_fields: &["x-api-key"],
            },
            Self::Openai => ProviderSpec {
                provider: Self::Openai,
                store_ref: "agent/openai",
                env_vars: &["OPENAI_API_KEY"],
                allowed_hosts: &["api.openai.com"],
                header_fields: &["authorization"],
            },
            Self::Google => ProviderSpec {
                provider: Self::Google,
                store_ref: "agent/google",
                env_vars: &["GEMINI_API_KEY"],
                allowed_hosts: &["generativelanguage.googleapis.com"],
                header_fields: &["x-goog-api-key"],
            },
            Self::Openrouter => ProviderSpec {
                provider: Self::Openrouter,
                store_ref: "agent/openrouter",
                env_vars: &["OPENROUTER_API_KEY"],
                allowed_hosts: &["openrouter.ai"],
                header_fields: &["authorization"],
            },
            Self::Github => ProviderSpec {
                provider: Self::Github,
                store_ref: "agent/github",
                env_vars: &["GH_TOKEN", "GITHUB_TOKEN"],
                allowed_hosts: &["api.github.com", "github.com"],
                header_fields: &["authorization"],
            },
        }
    }

    /// Host secret-store reference for this provider.
    pub const fn store_ref(self) -> &'static str {
        self.spec().store_ref
    }

    /// Look up a built-in provider from its host secret-store reference.
    pub fn from_store_ref(reference: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|provider| provider.store_ref() == reference)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Display for AgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate an agent address alias (`<kind>:<alias>`).
///
/// Allowed characters: lowercase ASCII letters, ASCII digits, and `-`; bounded to
/// [`MAX_ALIAS_LEN`] characters; must not start with `-`.
pub fn validate_alias(alias: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !alias.is_empty(),
        "agent alias cannot be empty (expected `[a-z0-9-]`, max {MAX_ALIAS_LEN} chars)"
    );
    anyhow::ensure!(
        alias.len() <= MAX_ALIAS_LEN,
        "agent alias `{alias}` is too long (maximum {MAX_ALIAS_LEN} characters)"
    );
    anyhow::ensure!(
        !alias.starts_with('-'),
        "agent alias `{alias}` cannot start with `-`"
    );
    anyhow::ensure!(
        alias
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "agent alias `{alias}` must contain only lowercase letters, digits, or `-`"
    );
    Ok(())
}

/// Build the executable and argv for a single non-interactive turn of `agent`.
///
/// The prompt is always passed as a single argv entry after `--` so text beginning with `-`
/// can never be interpreted as an option flag, and no shell is invoked.
pub fn headless_turn_command(
    agent: AgentKind,
    message: &str,
    resume_session_id: Option<&str>,
    yolo: bool,
) -> anyhow::Result<(String, Vec<String>)> {
    if let Some(sid) = resume_session_id {
        state::validate_agent_session_id(sid)?;
    }

    match agent {
        AgentKind::Claude => {
            let mut args = vec![
                "-p".to_string(),
                "--output-format".to_string(),
                "json".to_string(),
            ];
            if yolo {
                args.push("--dangerously-skip-permissions".to_string());
            }
            if let Some(sid) = resume_session_id {
                args.push("--resume".to_string());
                args.push(sid.to_string());
            }
            args.push("--".to_string());
            args.push(message.to_string());
            Ok(("claude".to_string(), args))
        }
        AgentKind::Opencode => {
            let mut args = vec![
                "run".to_string(),
                "--format".to_string(),
                "json".to_string(),
            ];
            if yolo {
                args.push("--auto".to_string());
            }
            if let Some(sid) = resume_session_id {
                args.push("--session".to_string());
                args.push(sid.to_string());
            }
            args.push("--".to_string());
            args.push(message.to_string());
            Ok(("opencode".to_string(), args))
        }
        AgentKind::Agy => {
            let mut args = vec![
                "--no-server".to_string(),
                "--output-format".to_string(),
                "json".to_string(),
            ];
            if yolo {
                args.push("--dangerously-skip-permissions".to_string());
            }
            if let Some(sid) = resume_session_id {
                args.push("--conversation".to_string());
                args.push(sid.to_string());
            }
            // `agy` attaches the prompt directly to `--print=<message>` so neither
            // subsequent flags nor a leading `-` in the message is mis-parsed.
            args.push(format!("--print={message}"));
            Ok(("agy".to_string(), args))
        }
        AgentKind::Shell => {
            anyhow::bail!(
                "`shell` is not a conversational agent; use `claude`, `opencode`, or `agy` (or run commands with `msb exec`)"
            );
        }
    }
}

/// Parse structured JSON/NDJSON stdout from a headless turn of `agent`.
///
/// Validates any extracted session or conversation ID before returning it.
pub fn parse_turn_output(agent: AgentKind, stdout: &str) -> anyhow::Result<ParsedTurnOutput> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{agent} returned empty output");
    }

    let parsed = match agent {
        AgentKind::Claude | AgentKind::Agy => parse_single_result_or_ndjson(trimmed)?,
        AgentKind::Opencode => parse_opencode_ndjson_or_object(trimmed)?,
        AgentKind::Shell => anyhow::bail!("`shell` does not produce conversational output"),
    };

    if let Some(ref sid) = parsed.session_id {
        state::validate_agent_session_id(sid)
            .map_err(|error| anyhow::anyhow!("{agent} returned invalid session id: {error}"))?;
    }

    Ok(parsed)
}

/// Return whether agent error output indicates a missing, expired, or unknown session.
pub fn looks_like_unknown_session(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    [
        "session not found",
        "no conversation found",
        "conversation not found",
        "unknown session",
        "invalid session",
        "unknown conversation",
        "invalid conversation",
        "could not find session",
        "could not find conversation",
        "no such session",
        "no such conversation",
        "failed to resume",
        "cannot resume",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn parse_single_result_or_ndjson(trimmed: &str) -> anyhow::Result<ParsedTurnOutput> {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return Ok(extract_result_object(&map));
    }

    let mut session_id = None;
    let mut last_result = None;
    let mut is_error = false;
    let mut saw_json = false;

    for line in trimmed.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(line)
        else {
            continue;
        };
        saw_json = true;
        if let Some(sid) = extract_session_id(&map) {
            session_id = Some(sid);
        }
        let kind = map.get("type").and_then(serde_json::Value::as_str);
        if kind == Some("error")
            || map
                .get("is_error")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        {
            is_error = true;
        }
        if kind == Some("result")
            || map.contains_key("result")
            || map.contains_key("response")
            || kind == Some("error")
        {
            last_result = Some(extract_result_object(&map));
        }
    }

    if let Some(mut res) = last_result {
        if res.session_id.is_none() {
            res.session_id = session_id;
        }
        res.is_error |= is_error;
        return Ok(res);
    }

    if saw_json {
        anyhow::bail!("could not locate a reply result in JSON output");
    }
    anyhow::bail!("agent output was not valid JSON")
}

fn parse_opencode_ndjson_or_object(trimmed: &str) -> anyhow::Result<ParsedTurnOutput> {
    let mut session_id = None;
    let mut text_parts = Vec::new();
    let mut error_parts = Vec::new();
    let mut is_error = false;
    let mut saw_json = false;

    for line in trimmed.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(line)
        else {
            continue;
        };
        saw_json = true;
        if let Some(sid) = extract_session_id(&map) {
            session_id = Some(sid);
        }
        match map.get("type").and_then(serde_json::Value::as_str) {
            Some("text") => {
                if let Some(text) = map
                    .get("part")
                    .and_then(serde_json::Value::as_object)
                    .and_then(|part| part.get("text"))
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| map.get("text").and_then(serde_json::Value::as_str))
                {
                    text_parts.push(text.to_string());
                }
            }
            Some("error") => {
                is_error = true;
                if let Some(msg) = extract_error_message(&map) {
                    error_parts.push(msg);
                }
            }
            _ => {}
        }
    }

    if saw_json && (!text_parts.is_empty() || is_error || session_id.is_some()) {
        let reply = if is_error && text_parts.is_empty() {
            error_parts.join("\n")
        } else {
            join_text_parts(&text_parts)
        };
        return Ok(ParsedTurnOutput {
            reply,
            session_id,
            is_error,
        });
    }

    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return Ok(extract_result_object(&map));
    }

    anyhow::bail!("opencode output was not valid JSON or NDJSON")
}

fn join_text_parts(parts: &[String]) -> String {
    let mut out = String::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        if !out.is_empty() && !out.ends_with('\n') && !part.starts_with('\n') {
            out.push('\n');
        }
        out.push_str(part);
    }
    out
}

fn extract_result_object(map: &serde_json::Map<String, serde_json::Value>) -> ParsedTurnOutput {
    let session_id = extract_session_id(map);
    let is_error = map
        .get("is_error")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || map.get("type").and_then(serde_json::Value::as_str) == Some("error");
    let reply = ["result", "response", "text", "message"]
        .iter()
        .find_map(|key| map.get(*key).and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .or_else(|| {
            if is_error {
                extract_error_message(map)
            } else {
                None
            }
        })
        .unwrap_or_default();
    ParsedTurnOutput {
        reply,
        session_id,
        is_error,
    }
}

fn extract_session_id(map: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    [
        "session_id",
        "sessionId",
        "sessionID",
        "conversation_id",
        "conversationId",
    ]
    .iter()
    .find_map(|key| map.get(*key).and_then(serde_json::Value::as_str))
    .map(str::to_string)
}

fn extract_error_message(map: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let value = map.get("error")?;
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    value
        .as_object()
        .and_then(|obj| {
            obj.get("data")
                .and_then(serde_json::Value::as_object)
                .and_then(|d| d.get("message"))
                .and_then(serde_json::Value::as_str)
                .or_else(|| obj.get("message").and_then(serde_json::Value::as_str))
        })
        .map(str::to_string)
}

/// Resolve which host-stored secrets to bind for `agent`.
///
/// Host environment variables are never read or bound silently. If no primary
/// provider is stored and a matching host env var is present, prints a single-line
/// hint pointing at `msb agent login <provider>`.
pub fn resolve_secrets_for_agent(
    agent: AgentKind,
    github_enabled: bool,
    quiet: bool,
) -> anyhow::Result<Vec<BoundSecret>> {
    let mut store_warned = false;
    let mut check_store =
        |reference: &str| HostSecretStore::exists(reference).map_err(|e| anyhow::anyhow!("{e}"));
    let (bindings, notices, store_error) = resolve_primary_secrets(agent, &mut check_store);

    if !quiet {
        if let Some(error) = store_error {
            store_warned = true;
            ui::warn(&format!(
                "could not read host secret store ({error}); continuing without host-stored credentials\n  hint: check `msb secret status`; on headless Linux without a Secret Service daemon, set MSB_SECRET_STORE=file"
            ));
        }
        for notice in notices {
            ui::notice("Credentials", notice);
        }
        if bindings.is_empty()
            && !store_warned
            && let Some((provider, var)) = find_unstored_host_env_hint(agent)
        {
            ui::notice(
                "Tip",
                &format!(
                    "{var} is set on the host but not used automatically; run `msb agent login {provider}` to store it safely"
                ),
            );
        }
    }

    let mut bindings = bindings;
    if github_enabled {
        let github_ref = ProviderKind::Github.store_ref();
        if !HostSecretStore::exists(github_ref).map_err(|error| {
            anyhow::anyhow!(
                "failed to check `github` credential at `{github_ref}`: {error}\n\
                 hint: check `msb secret status`; on headless Linux without a Secret Service daemon, set MSB_SECRET_STORE=file"
            )
        })? {
            anyhow::bail!(
                "`--github` requires a stored GitHub token; run `msb agent login github` first"
            );
        }
        append_provider_bindings(&mut bindings, ProviderKind::Github);
    }

    Ok(bindings)
}

/// Resolve primary secret bindings using a caller-supplied store presence probe.
///
/// Store errors are returned separately so callers can warn and continue launching
/// without host-stored credentials (for interactive in-agent login on headless hosts).
fn resolve_primary_secrets(
    agent: AgentKind,
    exists: &mut dyn FnMut(&str) -> anyhow::Result<bool>,
) -> (Vec<BoundSecret>, Vec<&'static str>, Option<String>) {
    let mut bindings = Vec::new();
    let mut notices = Vec::new();

    match agent {
        AgentKind::Claude => {
            let has_claude = match exists(ProviderKind::Claude.store_ref()) {
                Ok(present) => present,
                Err(error) => return (bindings, notices, Some(error.to_string())),
            };
            let has_anthropic = match exists(ProviderKind::Anthropic.store_ref()) {
                Ok(present) => present,
                Err(error) => return (bindings, notices, Some(error.to_string())),
            };
            if has_claude {
                append_provider_bindings(&mut bindings, ProviderKind::Claude);
                if has_anthropic {
                    notices.push(
                        "both `claude` and `anthropic` credentials are stored; binding only the `claude` subscription token",
                    );
                }
            } else if has_anthropic {
                append_provider_bindings(&mut bindings, ProviderKind::Anthropic);
            }
        }
        AgentKind::Opencode | AgentKind::Agy => {
            for &provider in agent.candidate_providers() {
                match exists(provider.store_ref()) {
                    Ok(true) => append_provider_bindings(&mut bindings, provider),
                    Ok(false) => {}
                    Err(error) => return (bindings, notices, Some(error.to_string())),
                }
            }
        }
        AgentKind::Shell => {}
    }

    (bindings, notices, None)
}

/// Expand a single provider into its guest env-var secret bindings.
pub fn append_provider_bindings(bindings: &mut Vec<BoundSecret>, provider: ProviderKind) {
    let spec = provider.spec();
    for &env_var in spec.env_vars {
        bindings.push(BoundSecret {
            env_var,
            store_ref: spec.store_ref,
            allowed_hosts: spec.allowed_hosts,
            header_fields: spec.header_fields,
        });
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn find_unstored_host_env_hint(agent: AgentKind) -> Option<(ProviderKind, &'static str)> {
    for &provider in agent.candidate_providers() {
        for &env_var in provider.spec().env_vars {
            if std::env::var_os(env_var).is_some() {
                return Some((provider, env_var));
            }
        }
    }
    None
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_command_includes_agent_defaults_and_yolo() {
        let extra = vec!["-p".to_string(), "hello".to_string()];

        assert_eq!(
            AgentKind::Claude.launch_command(false, &extra),
            ("claude".to_string(), vec!["-p".into(), "hello".into()])
        );
        assert_eq!(
            AgentKind::Claude.launch_command(true, &extra),
            (
                "claude".to_string(),
                vec![
                    "--dangerously-skip-permissions".into(),
                    "-p".into(),
                    "hello".into()
                ]
            )
        );
        assert_eq!(
            AgentKind::Agy.launch_command(true, &extra),
            (
                "agy".to_string(),
                vec![
                    "--no-server".into(),
                    "--dangerously-skip-permissions".into(),
                    "-p".into(),
                    "hello".into()
                ]
            )
        );
        assert_eq!(
            AgentKind::Opencode.launch_command(true, &extra),
            (
                "opencode".to_string(),
                vec!["--auto".into(), "-p".into(), "hello".into()]
            )
        );
        assert_eq!(
            AgentKind::Opencode.launch_command(true, &["run".into(), "hi".into()]),
            (
                "opencode".to_string(),
                vec!["run".into(), "--auto".into(), "hi".into()]
            )
        );
        assert_eq!(
            AgentKind::Shell.launch_command(false, &["-c".into(), "id".into()]),
            ("/bin/bash".to_string(), vec!["-c".into(), "id".into()])
        );
    }

    #[test]
    fn resolve_primary_secrets_warns_on_store_error_without_failing() {
        let mut failing_store = |_ref: &str| Err(anyhow::anyhow!("no secret service"));
        let (bindings, _notices, error) =
            resolve_primary_secrets(AgentKind::Claude, &mut failing_store);
        assert!(bindings.is_empty());
        assert!(error.unwrap().contains("no secret service"));
    }

    #[test]
    fn resolve_primary_secrets_prefers_claude_over_anthropic() {
        let mut both_store = |_ref: &str| Ok(true);
        let (bindings, notices, error) =
            resolve_primary_secrets(AgentKind::Claude, &mut both_store);
        assert!(error.is_none());
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].env_var, "CLAUDE_CODE_OAUTH_TOKEN");
        assert_eq!(notices.len(), 1);
    }

    #[test]
    fn path_includes_usr_local_sbin_and_provider_lookup_round_trips() {
        assert!(
            AGENT_PATH
                .split(':')
                .any(|entry| entry == "/usr/local/sbin")
        );
        for &provider in ProviderKind::ALL {
            assert_eq!(
                ProviderKind::from_store_ref(provider.store_ref()),
                Some(provider)
            );
        }
        assert_eq!(ProviderKind::from_store_ref("custom/other"), None);
    }

    #[test]
    fn provider_specs_use_narrow_header_allowlists() {
        assert_eq!(
            ProviderKind::Claude.spec().header_fields,
            &["authorization"]
        );
        assert_eq!(ProviderKind::Anthropic.spec().header_fields, &["x-api-key"]);
        assert_eq!(
            ProviderKind::Google.spec().header_fields,
            &["x-goog-api-key"]
        );
        assert_eq!(
            ProviderKind::Openai.spec().header_fields,
            &["authorization"]
        );
        assert_eq!(
            ProviderKind::Openrouter.spec().header_fields,
            &["authorization"]
        );
        assert_eq!(
            ProviderKind::Github.spec().header_fields,
            &["authorization"]
        );
        assert_eq!(
            ProviderKind::Github.spec().env_vars,
            &["GH_TOKEN", "GITHUB_TOKEN"]
        );
    }

    #[test]
    fn agy_sets_file_token_storage_and_disables_auto_update() {
        let envs = AgentKind::Agy.static_env();
        assert!(envs.contains(&("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")));
        assert!(envs.contains(&("AGY_CLI_DISABLE_AUTO_UPDATE", "true")));
        assert!(envs.contains(&("USER", AGENT_USER)));
        assert!(envs.contains(&("HOME", AGENT_HOME)));
    }

    #[test]
    fn agent_address_parses_and_validates_aliases() {
        let plain: AgentAddress = "claude".parse().unwrap();
        assert_eq!(plain.kind(), AgentKind::Claude);
        assert_eq!(plain.alias(), None);
        assert_eq!(plain.to_string(), "claude");

        let named: AgentAddress = "antigravity:rev-1".parse().unwrap();
        assert_eq!(named.kind(), AgentKind::Agy);
        assert_eq!(named.alias(), Some("rev-1"));
        assert_eq!(named.to_string(), "agy:rev-1");

        let max_alias = format!("claude:{}", "a".repeat(MAX_ALIAS_LEN));
        assert!(max_alias.parse::<AgentAddress>().is_ok());

        let too_long = format!("claude:{}", "a".repeat(MAX_ALIAS_LEN + 1));
        for bad in [
            "",
            "unknown",
            "claude:",
            "claude:-bad",
            "claude:Bad",
            "claude:a_b",
            "claude:a:b",
            too_long.as_str(),
        ] {
            assert!(
                bad.parse::<AgentAddress>().is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn headless_turn_command_separates_message_with_double_dash() {
        let (cmd, args) =
            headless_turn_command(AgentKind::Claude, "--help", Some("sid-1"), true).unwrap();
        assert_eq!(cmd, "claude");
        assert_eq!(
            args,
            vec![
                "-p",
                "--output-format",
                "json",
                "--dangerously-skip-permissions",
                "--resume",
                "sid-1",
                "--",
                "--help",
            ]
        );

        let (cmd, args) =
            headless_turn_command(AgentKind::Opencode, "-v", Some("ses_123"), true).unwrap();
        assert_eq!(cmd, "opencode");
        assert_eq!(
            args,
            vec![
                "run",
                "--format",
                "json",
                "--auto",
                "--session",
                "ses_123",
                "--",
                "-v",
            ]
        );

        let (cmd, args) =
            headless_turn_command(AgentKind::Agy, "--print", Some("conv-9"), false).unwrap();
        assert_eq!(cmd, "agy");
        assert_eq!(
            args,
            vec![
                "--no-server",
                "--output-format",
                "json",
                "--conversation",
                "conv-9",
                "--print=--print",
            ]
        );

        let (_, leading_dash_agy) =
            headless_turn_command(AgentKind::Agy, "-v", None, true).unwrap();
        assert_eq!(
            leading_dash_agy,
            vec![
                "--no-server",
                "--output-format",
                "json",
                "--dangerously-skip-permissions",
                "--print=-v",
            ]
        );

        assert!(headless_turn_command(AgentKind::Shell, "hi", None, false).is_err());
        assert!(headless_turn_command(AgentKind::Claude, "hi", Some("-bad"), false).is_err());
    }

    #[test]
    fn parse_turn_output_handles_claude_opencode_agy_and_rejects_bad_ids() {
        let claude = parse_turn_output(
            AgentKind::Claude,
            r#"{"type":"result","is_error":false,"result":"done","session_id":"abc-123"}"#,
        )
        .unwrap();
        assert_eq!(claude.reply, "done");
        assert_eq!(claude.session_id.as_deref(), Some("abc-123"));
        assert!(!claude.is_error);

        let agy = parse_turn_output(
            AgentKind::Agy,
            r#"{"conversation_id":"conv_42","response":"hello"}"#,
        )
        .unwrap();
        assert_eq!(agy.reply, "hello");
        assert_eq!(agy.session_id.as_deref(), Some("conv_42"));

        let opencode_stream = concat!(
            r#"{"type":"step_start","sessionID":"ses_99"}"#,
            "\n",
            r#"{"type":"text","sessionID":"ses_99","part":{"text":"First step."}}"#,
            "\n",
            r#"{"type":"text","sessionID":"ses_99","part":{"text":"Second step."}}"#,
            "\n",
            r#"{"type":"text","sessionID":"ses_99","part":{"text":"\nThird step."}}"#,
        );
        let oc = parse_turn_output(AgentKind::Opencode, opencode_stream).unwrap();
        assert_eq!(oc.reply, "First step.\nSecond step.\nThird step.");
        assert_eq!(oc.session_id.as_deref(), Some("ses_99"));
        assert!(!oc.is_error);

        let oc_err = parse_turn_output(
            AgentKind::Opencode,
            r#"{"type":"error","sessionID":"ses_99","error":{"data":{"message":"session not found"}}}"#,
        )
        .unwrap();
        assert!(oc_err.is_error);
        assert!(looks_like_unknown_session(&oc_err.reply));

        assert!(
            parse_turn_output(
                AgentKind::Claude,
                r#"{"type":"result","result":"ok","session_id":"-bad"}"#,
            )
            .is_err()
        );
        assert!(
            parse_turn_output(
                AgentKind::Claude,
                r#"{"type":"result","result":"ok","session_id":"../etc"}"#,
            )
            .is_err()
        );
        assert!(parse_turn_output(AgentKind::Claude, "not json at all").is_err());
    }
}
