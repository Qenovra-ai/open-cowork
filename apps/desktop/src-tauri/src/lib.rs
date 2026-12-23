#![forbid(unsafe_code)]

//! OpenCowork Tauri v2 Host Broker (`OCW-029` / `ADR-002`).
//!
//! Enforces non-negotiable security boundaries in memory-safe Rust (zero external crates):
//!   1. Strict declarative IPC command allowlist (no arbitrary shell IPC).
//!   2. Zero-root-mount canonical filesystem guard on Unix AND Windows (`ADR-003` / `THREAT-01`).
//!   3. Server-side case-insensitive rejection of caller-supplied RPC privilege overrides (`THREAT-03`).
//!   4. Strict loopback-only sidecar URL validation.
//!   5. Private file/directory permission enforcement (POSIX `0600`/`0700`, Windows NTFS DACL).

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
    "/etc",
    "/private/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/usr",
    "/sbin",
    "/bin",
    "/System",
    "/Library",
];

const FORBIDDEN_HOME_SUBDIRS: &[&str] = &[
    ".ssh", ".aws", ".gnupg", ".kube", ".config/gcloud", ".docker",
];

const RESERVED_DOS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const FORBIDDEN_WIN_SYSTEM_SUBTREES: &[&str] = &[
    "\\windows",
    "\\program files",
    "\\program files (x86)",
    "\\programdata",
    "\\recovery",
    "\\system volume information",
    "\\$recycle.bin",
];

const FORBIDDEN_WIN_PROFILE_SUBDIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".config\\gcloud",
    "appdata\\roaming\\microsoft\\credentials",
    "appdata\\local\\microsoft\\credentials",
    "appdata\\roaming\\microsoft\\protect",
];

#[derive(Debug, PartialEq, Eq)]
pub enum BrokerError {
    CommandDenied(String),
    MountForbidden(String),
    MountInvalid(String),
    RpcOverrideForbidden(String),
    UrlForbidden(String),
    PermissionFailed(String),
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CommandDenied(s)
            | Self::MountForbidden(s)
            | Self::MountInvalid(s)
            | Self::RpcOverrideForbidden(s)
            | Self::UrlForbidden(s)
            | Self::PermissionFailed(s) => write!(f, "{s}"),
        }
    }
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

/// Unified broker check: enforces command allowlist and rejects forbidden RPC overrides.
pub fn authorize_broker_request(cmd: &str, rpc_keys: &[&str]) -> Result<(), BrokerError> {
    authorize_ipc_command(cmd)?;
    validate_rpc_keys(rpc_keys)
}

/// Validates that a host mount directory exists, is a directory, and does NOT
/// violate the zero-root-mount or sensitive-subtree invariant (ADR-003 / THREAT-01).
pub fn validate_mount_path(raw: &Path, home_dir: &Path) -> Result<PathBuf, BrokerError> {
    if cfg!(windows) {
        if let Some(s) = raw.to_str() {
            let home_s = home_dir.to_str();
            validate_windows_mount_path_str(s, home_s)?;
        }
    }
    let canonical = raw
        .canonicalize()
        .map_err(|e| BrokerError::MountInvalid(format!("ERR_MOUNT_INVALID: {e}")))?;
    if !canonical.is_dir() {
        return Err(BrokerError::MountInvalid(
            "ERR_MOUNT_INVALID: mount target must be a directory".to_string(),
        ));
    }
    if canonical == Path::new("/")
        || canonical == Path::new("/var")
        || canonical == Path::new("/private/var")
    {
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

fn normalize_win_slashes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_slash = false;
    for ch in input.chars() {
        if ch == '/' || ch == '\\' {
            if !prev_slash {
                out.push('\\');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.ends_with('\\') {
        out.pop();
    }
    out
}

/// Pure Windows NTFS / Win32 path validator (testable on Linux, macOS, and Windows CI).
pub fn validate_windows_mount_path_str(
    raw: &str,
    user_profile: Option<&str>,
) -> Result<String, BrokerError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20) {
        return Err(BrokerError::MountInvalid(
            "ERR_WIN_MOUNT_INVALID: empty path or control characters".to_string(),
        ));
    }
    let trimmed = raw;
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return Err(BrokerError::MountForbidden(format!(
            "ERR_WIN_MOUNT_FORBIDDEN: UNC/device namespace paths are forbidden (\"{raw}\")"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(BrokerError::MountInvalid(format!(
            "ERR_WIN_MOUNT_INVALID: expected absolute drive path (e.g. C:\\workspace), got \"{raw}\""
        )));
    }
    let drive = (bytes[0] as char).to_ascii_uppercase();
    let rest = &trimmed[3..];
    if rest.contains(':') {
        return Err(BrokerError::MountForbidden(format!(
            "ERR_WIN_MOUNT_FORBIDDEN: NTFS alternate data streams (':') are forbidden (\"{raw}\")"
        )));
    }

    let normalized = normalize_win_slashes(&format!("{drive}:\\{rest}"));
    if normalized.len() == 2 && normalized.ends_with(':') {
        return Err(BrokerError::MountForbidden(format!(
            "ERR_WIN_MOUNT_FORBIDDEN: mounting drive root \"{drive}:\\\" is prohibited"
        )));
    }

    for seg in rest.split(['\\', '/']).filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(BrokerError::MountForbidden(format!(
                "ERR_WIN_MOUNT_FORBIDDEN: traversal segment \"{seg}\" is prohibited"
            )));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(BrokerError::MountForbidden(format!(
                "ERR_WIN_MOUNT_FORBIDDEN: trailing dot/space segment \"{seg}\" is prohibited"
            )));
        }
        let base = seg.split('.').next().unwrap_or("").to_ascii_uppercase();
        if RESERVED_DOS_NAMES.contains(&base.as_str()) {
            return Err(BrokerError::MountForbidden(format!(
                "ERR_WIN_MOUNT_FORBIDDEN: reserved DOS device name \"{seg}\" is prohibited"
            )));
        }
    }

    let lower = normalized.to_ascii_lowercase();
    let without_drive = &lower[2..];
    for sys_dir in FORBIDDEN_WIN_SYSTEM_SUBTREES {
        if without_drive == *sys_dir
            || without_drive
                .strip_prefix(sys_dir)
                .is_some_and(|r| r.starts_with('\\'))
        {
            return Err(BrokerError::MountForbidden(format!(
                "ERR_WIN_MOUNT_FORBIDDEN: mounting Windows system subtree \"{normalized}\" is prohibited"
            )));
        }
    }

    if let Some(profile) = user_profile {
        let pbytes = profile.as_bytes();
        if pbytes.len() >= 3 && pbytes[0].is_ascii_alphabetic() && pbytes[1] == b':' {
            let prof_norm = normalize_win_slashes(profile).to_ascii_lowercase();
            if lower == prof_norm {
                return Err(BrokerError::MountForbidden(format!(
                    "ERR_WIN_MOUNT_FORBIDDEN: mounting user profile root \"{normalized}\" is prohibited"
                )));
            }
            for rel in FORBIDDEN_WIN_PROFILE_SUBDIRS {
                let blocked = format!("{prof_norm}\\{rel}");
                if lower == blocked
                    || lower
                        .strip_prefix(&blocked)
                        .is_some_and(|r| r.starts_with('\\'))
                {
                    return Err(BrokerError::MountForbidden(format!(
                        "ERR_WIN_MOUNT_FORBIDDEN: mounting Windows credential dir \"{normalized}\" is prohibited"
                    )));
                }
            }
        }
    }

    Ok(normalized)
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

/// Enforces that desktop sidecar connections target strictly loopback HTTP URLs.
pub fn validate_sidecar_url(url: &str) -> Result<(), BrokerError> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        BrokerError::UrlForbidden(format!(
            "ERR_SIDECAR_URL_FORBIDDEN: only http:// loopback URLs allowed, got \"{url}\""
        ))
    })?;
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port_str) = authority.split_once(':').ok_or_else(|| {
        BrokerError::UrlForbidden(format!(
            "ERR_SIDECAR_URL_FORBIDDEN: explicit loopback port required in \"{url}\""
        ))
    })?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err(BrokerError::UrlForbidden(format!(
            "ERR_SIDECAR_URL_FORBIDDEN: non-loopback host \"{host}\" rejected"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        BrokerError::UrlForbidden(format!(
            "ERR_SIDECAR_URL_FORBIDDEN: invalid port \"{port_str}\""
        ))
    })?;
    if port == 0 {
        return Err(BrokerError::UrlForbidden(
            "ERR_SIDECAR_URL_FORBIDDEN: port must be non-zero".to_string(),
        ));
    }
    Ok(())
}

/// Applies strict owner-only permissions:
///   - Unix: `0700` for directories, `0600` for files.
///   - Windows: strips inherited ACEs and grants Full Control only to `SYSTEM` + current user via `icacls`.
#[cfg(unix)]
pub fn set_private_permissions(path: &Path) -> Result<(), BrokerError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if path.is_dir() { 0o700 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| {
        BrokerError::PermissionFailed(format!(
            "ERR_PERM_FAILED: failed to chmod {mode:o} on \"{}\": {e}",
            path.display()
        ))
    })
}

#[cfg(windows)]
pub fn set_private_permissions(path: &Path) -> Result<(), BrokerError> {
    let user = std::env::var("USERNAME").map_err(|_| {
        BrokerError::PermissionFailed("ERR_PERM_FAILED: USERNAME env var missing".to_string())
    })?;
    let grant_user = if path.is_dir() {
        format!("{user}:(OI)(CI)F")
    } else {
        format!("{user}:F")
    };
    let grant_sys = if path.is_dir() {
        "*S-1-5-18:(OI)(CI)F"
    } else {
        "*S-1-5-18:F"
    };
    let status = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant_user, grant_sys])
        .status()
        .map_err(|e| BrokerError::PermissionFailed(format!("ERR_PERM_FAILED: icacls failed: {e}")))?;
    if !status.success() {
        return Err(BrokerError::PermissionFailed(format!(
            "ERR_PERM_FAILED: icacls exited with status {status}"
        )));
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
        assert!(authorize_broker_request("session_list", &["command", "args"]).is_ok());
        assert!(matches!(
            authorize_ipc_command("exec_host_shell"),
            Err(BrokerError::CommandDenied(_))
        ));
        assert!(matches!(
            authorize_broker_request("session_list", &["ISRESUME"]),
            Err(BrokerError::RpcOverrideForbidden(_))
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

        #[cfg(unix)]
        {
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
        }
        #[cfg(windows)]
        {
            assert!(matches!(
                validate_mount_path(Path::new("C:\\"), &home),
                Err(BrokerError::MountForbidden(_))
            ));
            assert!(matches!(
                validate_mount_path(Path::new("C:\\Windows\\System32"), &home),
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
        assert!(set_private_permissions(&ws).is_ok());

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn test_windows_mount_path_guard() {
        let prof = Some("C:\\Users\\alice");
        for bad in [
            "\\\\server\\share\\docs",
            "\\\\?\\C:\\workspace",
            "\\\\.\\PhysicalDrive0",
            "C:\\",
            "C:\\Windows\\System32",
            "C:\\Program Files\\OpenCowork",
            "C:\\Users\\alice",
            "C:\\Users\\alice\\.ssh",
            "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Credentials",
            "C:\\work\\secret.txt:ads",
            "C:\\work\\CON",
            "C:\\work\\NUL.txt",
            "C:\\work\\trail.",
            "C:\\work\\space ",
            "C:\\work\\..\\Windows",
        ] {
            assert!(
                validate_windows_mount_path_str(bad, prof).is_err(),
                "expected Windows path rejected: {bad}"
            );
        }
        assert_eq!(
            validate_windows_mount_path_str("c:/Users/alice/projects/brief/", prof).unwrap(),
            "C:\\Users\\alice\\projects\\brief"
        );
    }

    #[test]
    fn test_sidecar_url_loopback_only() {
        assert!(validate_sidecar_url("http://127.0.0.1:4173").is_ok());
        assert!(validate_sidecar_url("http://localhost:4173/api/health").is_ok());
        assert!(validate_sidecar_url("https://evil.example:443").is_err());
        assert!(validate_sidecar_url("http://0.0.0.0:4173").is_err());
        assert!(validate_sidecar_url("http://169.254.169.254:80").is_err());
        assert!(validate_sidecar_url("http://127.0.0.1:0").is_err());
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
