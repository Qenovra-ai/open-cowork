#![forbid(unsafe_code)]

//! OpenCowork Tauri v2 Host Broker (`OCW-029` / `ADR-002`).
//!
//! Enforces three non-negotiable security boundaries in memory-safe Rust:
//!   1. Strict declarative IPC command allowlist (no arbitrary shell IPC).
//!   2. Zero-root-mount canonical filesystem guard (`ADR-003` / `THREAT-01`).
//!   3. Server-side rejection of caller-supplied RPC privilege overrides (`THREAT-03`).

use std::path::{Path, PathBuf};

pub const ALLOWED_IPC_COMMANDS: &[&str] = &[
    "session_create",
    "session_list",
    "session_delete",
    "sandbox_verify",
    "plugin_scan",
    "mcp_pin",
    "mcp_verify",
    "pi_assess",
    "policy_evaluate",
    "artifact_package",
    "office_generate",
    "browser_snapshot",
];

pub const FORBIDDEN_RPC_FIELDS: &[&str] = &[
    "isResume",
    "user",
    "uid",
    "gid",
    "allowedDomains",
    "mounts",
    "privileged",
    "unshare",
    "netMode",
];

const FORBIDDEN_SYSTEM_SUBTREES: &[&str] = &[
    "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/usr", "/sbin", "/bin",
];

const FORBIDDEN_HOME_SUBDIRS: &[&str] = &[
    ".ssh", ".aws", ".gnupg", ".kube", ".config/gcloud", ".docker",
];

#[derive(Debug, PartialEq, Eq)]
pub enum BrokerError {
    CommandDenied(String),
    MountForbidden(String),
    MountInvalid(String),
    RpcOverrideForbidden(String),
}

/// Validates that an IPC command requested by the webview is explicitly allowlisted.
pub fn authorize_ipc_command(cmd: &str) -> Result<(), BrokerError> {
    if ALLOWED_IPC_COMMANDS.contains(&cmd) {
        Ok(())
    } else {
        Err(BrokerError::CommandDenied(format!(
            "ERR_IPC_DENIED: command \"{cmd}\" is not in the Tauri capability allowlist"
        )))
    }
}

/// Validates that a host mount directory exists, is a directory, and does NOT
/// violate the zero-root-mount or sensitive-subtree invariant (ADR-003 / THREAT-01).
pub fn validate_mount_path(raw: &Path, home_dir: &Path) -> Result<PathBuf, BrokerError> {
    let canonical = raw
        .canonicalize()
        .map_err(|e| BrokerError::MountInvalid(format!("ERR_MOUNT_INVALID: {e}")))?;
    if !canonical.is_dir() {
        return Err(BrokerError::MountInvalid(
            "ERR_MOUNT_INVALID: mount target must be a directory".to_string(),
        ));
    }
    if canonical == Path::new("/") || canonical == Path::new("/var") {
        return Err(BrokerError::MountForbidden(format!(
            "ERR_MOUNT_FORBIDDEN: mounting system root \"{}\" is prohibited",
            canonical.display()
        )));
    }
    for forbidden in FORBIDDEN_SYSTEM_SUBTREES {
        let fp = Path::new(forbidden);
        if canonical == fp || canonical.starts_with(fp) {
            return Err(BrokerError::MountForbidden(format!(
                "ERR_MOUNT_FORBIDDEN: mounting system subtree \"{}\" is prohibited",
                canonical.display()
            )));
        }
    }
    if let Ok(canon_home) = home_dir.canonicalize() {
        if canonical == canon_home {
            return Err(BrokerError::MountForbidden(
                "ERR_MOUNT_FORBIDDEN: mounting $HOME directly is prohibited".to_string(),
            ));
        }
        for rel in FORBIDDEN_HOME_SUBDIRS {
            let sensitive = canon_home.join(rel);
            if canonical == sensitive || canonical.starts_with(&sensitive) {
                return Err(BrokerError::MountForbidden(format!(
                    "ERR_MOUNT_FORBIDDEN: mounting sensitive credential dir \"{}\" is prohibited",
                    canonical.display()
                )));
            }
        }
    }
    Ok(canonical)
}

/// Rejects caller-supplied RPC override keys case-insensitively (`THREAT-03`).
pub fn validate_rpc_keys(keys: &[&str]) -> Result<(), BrokerError> {
    for k in keys {
        let lower = k.trim().to_ascii_lowercase();
        if FORBIDDEN_RPC_FIELDS
            .iter()
            .any(|f| f.to_ascii_lowercase() == lower)
        {
            return Err(BrokerError::RpcOverrideForbidden(format!(
                "ERR_RPC_PARAM_FORBIDDEN: override \"{k}\" is rejected by host broker"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_ipc_allowlist_blocks_arbitrary_commands() {
        assert!(authorize_ipc_command("session_list").is_ok());
        assert!(authorize_ipc_command("office_generate").is_ok());
        assert!(authorize_ipc_command("browser_snapshot").is_ok());
        assert!(matches!(
            authorize_ipc_command("exec_host_shell"),
            Err(BrokerError::CommandDenied(_))
        ));
    }

    #[test]
    fn test_zero_root_mount_invariant() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let home = std::env::temp_dir().join(format!("ocw-rust-home-{nonce}"));
        let ssh_dir = home.join(".ssh");
        fs::create_dir_all(&ssh_dir).expect("mkdir ssh");

        assert!(matches!(
            validate_mount_path(Path::new("/"), &home),
            Err(BrokerError::MountForbidden(_))
        ));
        assert!(matches!(
            validate_mount_path(Path::new("/etc"), &home),
            Err(BrokerError::MountForbidden(_))
        ));
        if Path::new("/etc/ssl").is_dir() {
            assert!(matches!(
                validate_mount_path(Path::new("/etc/ssl"), &home),
                Err(BrokerError::MountForbidden(_))
            ));
        }
        assert!(matches!(
            validate_mount_path(&home, &home),
            Err(BrokerError::MountForbidden(_))
        ));
        assert!(matches!(
            validate_mount_path(&ssh_dir, &home),
            Err(BrokerError::MountForbidden(_))
        ));

        let ws = std::env::temp_dir().join(format!("ocw-rust-ws-{nonce}"));
        fs::create_dir_all(&ws).expect("mkdir ws");
        assert!(validate_mount_path(&ws, &home).is_ok());

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn test_rpc_override_rejection() {
        assert!(validate_rpc_keys(&["command", "args", "cwdLabel"]).is_ok());
        for bad in FORBIDDEN_RPC_FIELDS {
            assert!(matches!(
                validate_rpc_keys(&["command", bad]),
                Err(BrokerError::RpcOverrideForbidden(_))
            ));
        }
        for mixed in ["ISRESUME", "AllowedDomains", " UID ", "MoUnTs"] {
            assert!(matches!(
                validate_rpc_keys(&["command", mixed]),
                Err(BrokerError::RpcOverrideForbidden(_))
            ));
        }
    }
}
