use std::{
    env,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

use crate::cli::Tool;

#[derive(Clone, Copy)]
struct ToolRequirement {
    tool: Tool,
    package: &'static str,
    executables: &'static [&'static str],
}

const REQUIREMENTS: [ToolRequirement; 11] = [
    ToolRequirement {
        tool: Tool::Freshclam,
        package: "clamav",
        executables: &["freshclam"],
    },
    ToolRequirement {
        tool: Tool::Clamav,
        package: "clamav",
        executables: &["clamd", "clamdscan"],
    },
    ToolRequirement {
        tool: Tool::Rkhunter,
        package: "rkhunter",
        executables: &["rkhunter"],
    },
    ToolRequirement {
        tool: Tool::Lynis,
        package: "lynis",
        executables: &["lynis"],
    },
    ToolRequirement {
        tool: Tool::Pacman,
        package: "pacman",
        executables: &["pacman"],
    },
    ToolRequirement {
        tool: Tool::Ufw,
        package: "ufw",
        executables: &["ufw"],
    },
    ToolRequirement {
        tool: Tool::Opensnitch,
        package: "opensnitch",
        executables: &["opensnitchd"],
    },
    ToolRequirement {
        tool: Tool::Ss,
        package: "iproute2",
        executables: &["ss"],
    },
    ToolRequirement {
        tool: Tool::Systemctl,
        package: "systemd",
        executables: &["systemctl"],
    },
    ToolRequirement {
        tool: Tool::Loginctl,
        package: "systemd",
        executables: &["loginctl"],
    },
    ToolRequirement {
        tool: Tool::Journalctl,
        package: "systemd",
        executables: &["journalctl"],
    },
];

struct ExecutableStatus {
    name: &'static str,
    path: Option<PathBuf>,
}

struct ToolStatus {
    tool: Tool,
    package: &'static str,
    executables: Vec<ExecutableStatus>,
}

impl ToolStatus {
    fn is_available(&self) -> bool {
        self.executables
            .iter()
            .all(|executable| executable.path.is_some())
    }
}

pub fn render(selected: &[Tool]) -> String {
    let path = env::var_os("PATH").unwrap_or_default();
    render_with_path(selected, &path)
}

fn render_with_path(selected: &[Tool], path: &OsStr) -> String {
    let mut output = String::from("Dependency check (read-only):\n");
    for requirement in REQUIREMENTS
        .iter()
        .filter(|requirement| selected.contains(&requirement.tool))
    {
        let status = ToolStatus {
            tool: requirement.tool,
            package: requirement.package,
            executables: requirement
                .executables
                .iter()
                .map(|name| ExecutableStatus {
                    name,
                    path: find_executable(name, path),
                })
                .collect(),
        };
        if status.is_available() {
            let locations = status
                .executables
                .iter()
                .filter_map(|executable| executable.path.as_ref())
                .map(|path| format!("{:?}", path))
                .collect::<Vec<_>>()
                .join(", ");
            output.push_str(&format!("{}: available ({locations})\n", status.tool));
        } else {
            let missing = status
                .executables
                .iter()
                .filter(|executable| executable.path.is_none())
                .map(|executable| executable.name)
                .collect::<Vec<_>>()
                .join(", ");
            output.push_str(&format!(
                "{}: missing {missing} (Arch package: {}; install command: sudo pacman -S --needed {})\n",
                status.tool, status.package, status.package
            ));
        }
    }
    output.push_str("No packages were installed.\n");
    output
}

pub fn find_executable(name: &str, path: &OsStr) -> Option<PathBuf> {
    env::split_paths(path)
        .map(|directory| directory.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // access(X_OK) checks permissions for the current user, including ACLs.
        unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = env::temp_dir().join(format!(
                "simplesecurity-dependency-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn executable_lookup_rejects_non_executable_files() {
        let temp = TempDir::new();
        let file = temp.path().join("ufw");
        fs::write(&file, "not executable").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        assert_eq!(find_executable("ufw", temp.path().as_os_str()), None);
    }

    #[test]
    fn executable_lookup_returns_first_executable_from_path() {
        let temp = TempDir::new();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        let executable = second.join("ufw");
        fs::write(&executable, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let path = env::join_paths([first, second]).unwrap();

        assert_eq!(find_executable("ufw", &path), Some(executable));
    }
}
