#![forbid(unsafe_code)]

//! OpenCowork Desktop Host Broker Executable (`opencowork-broker` / `opencowork-broker.exe`).
//!
//! Zero-dependency memory-safe CLI & sidecar security gatekeeper designed to sit
//! beneath the Tauri v2 shell on Windows, macOS, and Linux.

use opencowork_broker::{
    authorize_broker_request, validate_mount_path, validate_sidecar_url,
    validate_windows_mount_path_str, ALLOWED_IPC_COMMANDS, FORBIDDEN_RPC_FIELDS,
};
use std::env;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::{Command, ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn run_self_check() -> Result<(), String> {
    // 1. IPC allowlist sanity
    authorize_broker_request("session_list", &["command", "args"]).map_err(|e| e.to_string())?;
    if authorize_broker_request("exec_host_shell", &[]).is_ok() {
        return Err("self-check failed: exec_host_shell was unexpectedly allowed".to_string());
    }
    if authorize_broker_request("session_list", &["ISRESUME"]).is_ok() {
        return Err("self-check failed: ISRESUME override was unexpectedly allowed".to_string());
    }
    // 2. Windows path guard sanity
    if validate_windows_mount_path_str("C:\\Windows\\System32", Some("C:\\Users\\alice")).is_ok() {
        return Err("self-check failed: C:\\Windows\\System32 was unexpectedly allowed".to_string());
    }
    // 3. Loopback sidecar URL sanity
    validate_sidecar_url("http://127.0.0.1:4173").map_err(|e| e.to_string())?;
    if validate_sidecar_url("http://169.254.169.254:80").is_ok() {
        return Err("self-check failed: metadata URL was unexpectedly allowed".to_string());
    }
    println!(
        "{{\"ok\":true,\"version\":\"{VERSION}\",\"commands\":{},\"forbiddenOverrides\":{}}}",
        ALLOWED_IPC_COMMANDS.len(),
        FORBIDDEN_RPC_FIELDS.len()
    );
    Ok(())
}

fn json_escape(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn run_stdio_broker() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let raw = line.map_err(|e| e.to_string())?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Simple whitespace-delimited protocol:
        //   AUTH <cmd> [key1,key2,...]
        //   WINMOUNT <path> [userProfile]
        //   SIDECAR <url>
        //   PING
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let resp = match parts.as_slice() {
            ["PING"] => "{\"ok\":true,\"pong\":true}".to_string(),
            ["AUTH", cmd] => match authorize_broker_request(cmd, &[]) {
                Ok(()) => "{\"ok\":true}".to_string(),
                Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e.to_string())),
            },
            ["AUTH", cmd, keys_csv] => {
                let keys: Vec<&str> = keys_csv.split(',').filter(|k| !k.is_empty()).collect();
                match authorize_broker_request(cmd, &keys) {
                    Ok(()) => "{\"ok\":true}".to_string(),
                    Err(e) => {
                        format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e.to_string()))
                    }
                }
            }
            ["WINMOUNT", path] => match validate_windows_mount_path_str(path, None) {
                Ok(norm) => format!("{{\"ok\":true,\"path\":\"{}\"}}", json_escape(&norm)),
                Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e.to_string())),
            },
            ["WINMOUNT", path, profile] => {
                match validate_windows_mount_path_str(path, Some(profile)) {
                    Ok(norm) => format!("{{\"ok\":true,\"path\":\"{}\"}}", json_escape(&norm)),
                    Err(e) => {
                        format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e.to_string()))
                    }
                }
            }
            ["SIDECAR", url] => match validate_sidecar_url(url) {
                Ok(()) => "{\"ok\":true}".to_string(),
                Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e.to_string())),
            },
            _ => "{\"ok\":false,\"error\":\"ERR_BROKER_UNKNOWN_OP\"}".to_string(),
        };
        writeln!(stdout, "{resp}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn launch_sidecar(node_bin: &str, sidecar_entry: &str, extra_args: &[String]) -> Result<(), String> {
    if !Path::new(sidecar_entry).is_file() {
        return Err(format!("ERR_SIDECAR_MISSING: \"{sidecar_entry}\" does not exist"));
    }
    let mut child = Command::new(node_bin)
        .arg(sidecar_entry)
        .args(extra_args)
        .spawn()
        .map_err(|e| format!("ERR_SIDECAR_SPAWN: {e}"))?;
    let status = child.wait().map_err(|e| format!("ERR_SIDECAR_WAIT: {e}"))?;
    if !status.success() {
        return Err(format!("ERR_SIDECAR_EXIT: exited with {status}"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result: Result<(), String> = match args.first().map(String::as_str) {
        Some("--version") | Some("-v") => {
            println!("opencowork-broker {VERSION}");
            Ok(())
        }
        Some("--self-check") => run_self_check(),
        Some("--authorize") => {
            let Some(cmd) = args.get(1) else {
                eprintln!("usage: opencowork-broker --authorize <cmd> [k1,k2,...]");
                return ExitCode::FAILURE;
            };
            let keys: Vec<&str> = args
                .get(2)
                .map(|s| s.split(',').filter(|k| !k.is_empty()).collect())
                .unwrap_or_default();
            authorize_broker_request(cmd, &keys)
                .map(|()| println!("{{\"ok\":true,\"command\":\"{}\"}}", json_escape(cmd)))
                .map_err(|e| e.to_string())
        }
        Some("--validate-mount") => {
            let Some(raw) = args.get(1) else {
                eprintln!("usage: opencowork-broker --validate-mount <path> [home]");
                return ExitCode::FAILURE;
            };
            let home_owned = args
                .get(2)
                .cloned()
                .or_else(|| env::var("HOME").ok())
                .or_else(|| env::var("USERPROFILE").ok())
                .unwrap_or_else(|| ".".to_string());
            validate_mount_path(Path::new(raw), Path::new(&home_owned))
                .map(|p| {
                    println!(
                        "{{\"ok\":true,\"canonical\":\"{}\"}}",
                        json_escape(&p.display().to_string())
                    )
                })
                .map_err(|e| e.to_string())
        }
        Some("--validate-win-mount") => {
            let Some(raw) = args.get(1) else {
                eprintln!("usage: opencowork-broker --validate-win-mount <path> [userProfile]");
                return ExitCode::FAILURE;
            };
            let prof = args.get(2).map(String::as_str);
            validate_windows_mount_path_str(raw, prof)
                .map(|p| println!("{{\"ok\":true,\"path\":\"{}\"}}", json_escape(&p)))
                .map_err(|e| e.to_string())
        }
        Some("--serve-stdio") => run_stdio_broker(),
        Some("--launch-sidecar") => {
            if args.len() < 3 {
                eprintln!("usage: opencowork-broker --launch-sidecar <nodeBin> <entry.mjs> [args...]");
                return ExitCode::FAILURE;
            }
            launch_sidecar(&args[1], &args[2], &args[3..])
        }
        _ => {
            eprintln!("OpenCowork Rust Host Broker v{VERSION}");
            eprintln!("Commands: --version | --self-check | --authorize <cmd> [keys] | --validate-mount <path> [home] | --validate-win-mount <path> [profile] | --serve-stdio | --launch-sidecar <node> <entry.mjs> [args...]");
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
