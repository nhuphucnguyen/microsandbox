//! `msb agent login|logout|status` — host secret-store management for agent providers.

use std::io::Read;

use anyhow::Context;
use clap::Args;
use microsandbox::HostSecretStore;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::ui::{self, OutputFormat};

use super::profile::ProviderKind;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Arguments for `msb agent login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Credential provider to store.
    #[arg(value_enum)]
    pub provider: ProviderKind,

    /// Read the credential from stdin instead of prompting interactively.
    #[arg(long)]
    pub value_stdin: bool,
}

/// Arguments for `msb agent logout`.
#[derive(Debug, Args)]
pub struct LogoutArgs {
    /// Credential provider to remove.
    #[arg(value_enum)]
    pub provider: ProviderKind,
}

/// Arguments for `msb agent status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Output format (json).
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub format: Option<OutputFormat>,
}

#[derive(Debug, Serialize)]
struct ProviderStatusRow {
    provider: &'static str,
    env_vars: &'static [&'static str],
    store_ref: &'static str,
    stored: bool,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Store a provider credential in the host secret store.
pub fn run_login(args: LoginArgs) -> anyhow::Result<()> {
    if args.provider == ProviderKind::Claude && !args.value_stdin {
        ui::notice(
            "Claude login",
            "run `claude setup-token` on your host and paste the resulting subscription token below",
        );
    }

    let value = read_secret_value(args.value_stdin)?;
    let store_ref = args.provider.store_ref();
    HostSecretStore::set(store_ref, value.as_str()).map_err(|error| {
        anyhow::anyhow!(
            "failed to store `{}` credential at `{store_ref}`: {error}\n\
             hint: check `msb secret status`; on headless Linux without a Secret Service daemon, set MSB_SECRET_STORE=file",
            args.provider
        )
    })?;

    ui::success("Stored credential", args.provider.as_str());
    Ok(())
}

/// Remove a stored provider credential from the host secret store.
pub fn run_logout(args: LogoutArgs) -> anyhow::Result<()> {
    let store_ref = args.provider.store_ref();
    HostSecretStore::remove(store_ref).map_err(|error| {
        anyhow::anyhow!(
            "failed to remove `{}` credential at `{store_ref}`: {error}\n\
             hint: check `msb secret status`",
            args.provider
        )
    })?;

    ui::success("Removed credential", args.provider.as_str());
    Ok(())
}

/// Display which provider credentials are stored without reading or printing values.
pub fn run_status(args: StatusArgs) -> anyhow::Result<()> {
    let mut rows = Vec::with_capacity(ProviderKind::ALL.len());
    for &provider in ProviderKind::ALL {
        let spec = provider.spec();
        let stored = HostSecretStore::exists(spec.store_ref).map_err(|error| {
            anyhow::anyhow!(
                "failed to check `{provider}` credential at `{}`: {error}\n\
                 hint: check `msb secret status`; on headless Linux without a Secret Service daemon, set MSB_SECRET_STORE=file",
                spec.store_ref
            )
        })?;
        rows.push(ProviderStatusRow {
            provider: spec.provider.as_str(),
            env_vars: spec.env_vars,
            store_ref: spec.store_ref,
            stored,
        });
    }

    if args.format == Some(OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    let mut table = ui::Table::new(&["PROVIDER", "ENV VAR", "STATUS"]);
    for row in rows {
        let status = if row.stored { "stored" } else { "not stored" };
        table.add_row(vec![
            row.provider.to_string(),
            row.env_vars.join(", "),
            status.to_string(),
        ]);
    }
    table.print();
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn read_secret_value(value_stdin: bool) -> anyhow::Result<Zeroizing<String>> {
    let value = if value_stdin {
        let mut value = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut value)
            .context("failed to read credential from stdin")?;
        let trimmed_len = value.trim_end_matches(['\r', '\n']).len();
        value.truncate(trimmed_len);
        value
    } else {
        Zeroizing::new(
            rpassword::prompt_password("Credential value: ")
                .context("failed to read credential from the terminal")?,
        )
    };

    if value.is_empty() {
        anyhow::bail!("credential value cannot be empty");
    }
    Ok(value)
}
