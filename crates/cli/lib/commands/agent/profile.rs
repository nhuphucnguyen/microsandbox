//! Built-in agent profiles and provider secret specifications.

use std::fmt;

use clap::ValueEnum;
use microsandbox::HostSecretStore;

use crate::ui;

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

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Built-in AI coding agent profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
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
}
