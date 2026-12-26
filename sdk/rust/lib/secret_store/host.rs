//! Public host-side secret store API for user-owned references.

use super::backend::{SecretNamespace, SecretStore, SecretStoreStatus};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-side secret store for user-owned secret references.
///
/// Uses the operating system credential store (`dev.microsandbox.secret`) by default.
/// Configure `"secrets": { "store": "file" }` in `config.json` or set `MSB_SECRET_STORE=file`
/// to opt into owner-private file storage under `$MSB_HOME/secrets/user/`. A protected
/// `managed.json` override takes precedence over both `config.json` and `MSB_SECRET_STORE`.
pub struct HostSecretStore;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostSecretStore {
    /// Inspect the active host secret-store backend and where its selection came from.
    ///
    /// Resolves `managed.json`, `MSB_SECRET_STORE`, `config.json`, and the built-in `keyring`
    /// default without constructing a backend or creating directories.
    pub fn status() -> MicrosandboxResult<SecretStoreStatus> {
        SecretStoreStatus::resolve_ambient(None, None).map(|(status, _)| status)
    }

    /// Verify a user-owned secret-store reference without accessing the backing store —
    /// rejects empty values, null bytes, and the reserved `msb-managed/` prefix.
    pub fn verify_reference(reference: &str) -> MicrosandboxResult<()> {
        SecretStore::verify_user_reference(reference)
    }

    /// Check whether a user-owned secret value is stored under `reference` without returning it.
    ///
    /// References starting with the reserved `msb-managed/` prefix are rejected.
    pub fn exists(reference: &str) -> MicrosandboxResult<bool> {
        SecretStore::verify_user_reference(reference)?;

        let store = SecretStore::from_ambient()?;

        store
            .get(SecretNamespace::User, reference)
            .map(|value| value.is_some())
            .map_err(MicrosandboxError::Custom)
    }

    /// Stores a secret value under an opaque user-owned reference.
    ///
    /// References starting with the reserved `msb-managed/` prefix are rejected.
    pub fn set(reference: &str, value: &str) -> MicrosandboxResult<()> {
        SecretStore::verify_user_entry(reference, value)?;

        let store = SecretStore::from_ambient()?;

        store
            .set(SecretNamespace::User, reference, value.as_bytes())
            .map_err(MicrosandboxError::Custom)
    }

    /// Removes a user-owned secret value. Removing a missing reference succeeds.
    ///
    /// References starting with the reserved `msb-managed/` prefix are rejected.
    pub fn remove(reference: &str) -> MicrosandboxResult<()> {
        SecretStore::verify_user_reference(reference)?;

        let store = SecretStore::from_ambient()?;

        store
            .remove(SecretNamespace::User, reference)
            .map_err(MicrosandboxError::Custom)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::HostSecretStore;

    #[test]
    fn rejects_invalid_and_reserved_references_before_store_access() {
        assert!(HostSecretStore::verify_reference("team/api-key").is_ok());
        assert!(HostSecretStore::verify_reference("").is_err());
        assert!(HostSecretStore::verify_reference("bad\0reference").is_err());
        assert!(
            HostSecretStore::verify_reference("msb-managed/cat/owner/entry")
                .unwrap_err()
                .to_string()
                .contains("msb-managed/")
        );

        assert!(HostSecretStore::set("", "value").is_err());
        assert!(HostSecretStore::set("bad\0reference", "value").is_err());
        assert!(HostSecretStore::set("valid", "").is_err());
        assert!(HostSecretStore::remove("").is_err());

        let set_err = HostSecretStore::set("msb-managed/cat/owner/entry", "value")
            .unwrap_err()
            .to_string();
        assert!(set_err.contains("msb-managed/"));

        let remove_err = HostSecretStore::remove("msb-managed/cat/owner/entry")
            .unwrap_err()
            .to_string();
        assert!(remove_err.contains("msb-managed/"));

        assert!(HostSecretStore::exists("").is_err());
        assert!(HostSecretStore::exists("bad\0reference").is_err());
        let exists_err = HostSecretStore::exists("msb-managed/cat/owner/entry")
            .unwrap_err()
            .to_string();
        assert!(exists_err.contains("msb-managed/"));
    }

    #[test]
    fn exists_tracks_file_store_entries_without_returning_values() {
        let _env_guard = crate::test_support::lock_env();
        let previous = [super::super::backend::SECRET_STORE_ENV_VAR, "MSB_HOME"]
            .map(|name| (name, std::env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                for (name, value) in previous {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe {
            std::env::set_var(super::super::backend::SECRET_STORE_ENV_VAR, "file");
            std::env::set_var("MSB_HOME", dir.path());
        }

        let reference = "agent/test-provider";
        assert!(!HostSecretStore::exists(reference).unwrap());

        HostSecretStore::set(reference, "dummy-secret-value").unwrap();
        assert!(HostSecretStore::exists(reference).unwrap());

        HostSecretStore::remove(reference).unwrap();
        assert!(!HostSecretStore::exists(reference).unwrap());
    }
}
