//! Preparation of a private ClamAV configuration.

use std::{fmt::Write, os::unix::ffi::OsStrExt, path::Path};

/// Configuration text and native settings that must be disclosed to the user.
pub struct PrivateDaemonConfig {
    pub contents: String,
    pub overridden: Vec<String>,
}

/// Construct an isolated configuration while preserving supported scan options.
/// Unsupported active directives are rejected rather than silently changed.
pub fn private_daemon_config(native: &str, socket: &Path) -> Result<PrivateDaemonConfig, String> {
    let path = socket.as_os_str().as_bytes();
    if !socket.is_absolute()
        || path.len() >= 108
        || path.iter().any(|byte| !byte.is_ascii_graphic())
    {
        return Err(
            "private ClamAV socket must be an absolute, short ASCII path without spaces".into(),
        );
    }
    let mut output = String::new();
    let mut overridden = Vec::new();
    for (index, line) in native.lines().enumerate() {
        if line
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(format!(
                "invalid control character in native ClamAV configuration on line {}",
                index + 1
            ));
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let directive = line.split_ascii_whitespace().next().unwrap_or_default();
        match directive {
            // The private instance must not bind a shared listener, change identity,
            // or write to the system daemon's PID file or log.
            "LocalSocket" | "LocalSocketGroup" | "LocalSocketMode" | "FixStaleSocket"
            | "TCPSocket" | "TCPAddr" | "User" | "PidFile" | "LogFile" | "TemporaryDirectory" => {
                overridden.push(directive.to_owned());
                continue;
            }
            // Keep the initial allowlist small. New options require review and tests.
            "DatabaseDirectory" | "MaxScanSize" | "LogTime" => {
                if line.split_ascii_whitespace().count() != 2 {
                    return Err(format!(
                        "invalid native ClamAV directive {directive} on line {}",
                        index + 1
                    ));
                }
                output.push_str(line);
                output.push('\n');
            }
            _ => {
                return Err(format!(
                    "unsupported native ClamAV directive {directive} on line {}",
                    index + 1
                ));
            }
        }
    }
    let path = std::str::from_utf8(path).map_err(|_| "invalid private socket path")?;
    let temporary_directory = socket
        .parent()
        .and_then(Path::to_str)
        .ok_or("private socket has no valid parent directory")?;
    writeln!(
        output,
        "LocalSocket {path}\nLocalSocketMode 600\nFixStaleSocket no\nTemporaryDirectory {temporary_directory}"
    )
    .map_err(|_| "cannot construct private ClamAV configuration")?;
    Ok(PrivateDaemonConfig {
        contents: output,
        overridden,
    })
}
