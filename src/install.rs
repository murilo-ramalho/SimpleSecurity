use std::{
    io::{self, BufRead, Write},
    path::Path,
};

use simplesecurity::runner::{CommandSpec, Privilege};

pub fn confirm_install<R: BufRead, W: Write>(
    packages: &[&str],
    input: &mut R,
    output: &mut W,
) -> io::Result<bool> {
    writeln!(output, "Missing Arch package(s): {}", packages.join(", "))?;
    write!(output, "Install now? [y/N] ")?;
    output.flush()?;

    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

pub fn pacman_install_command(
    check_name: impl Into<String>,
    pacman: &Path,
    packages: &[&str],
) -> CommandSpec {
    CommandSpec::new(check_name, pacman)
        .args(["-S", "--needed"])
        .args(packages.iter().copied())
        .privileged(Privilege::Required)
        .interactive_io()
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::runner::{CancellationToken, Runner, TaskStatus};
    use std::{
        fs,
        io::Cursor,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn install_prompt_defaults_to_no_and_accepts_explicit_yes() {
        let mut output = Vec::new();
        assert!(!confirm_install(&["ufw"], &mut Cursor::new("\n"), &mut output).unwrap());
        assert!(confirm_install(&["ufw"], &mut Cursor::new("yes\n"), &mut output).unwrap());
        assert!(confirm_install(&["ufw"], &mut Cursor::new("Y\n"), &mut output).unwrap());
        assert!(!confirm_install(&["ufw"], &mut Cursor::new("maybe\n"), &mut output).unwrap());
        assert!(String::from_utf8(output).unwrap().contains("[y/N]"));
    }

    #[test]
    fn pacman_install_uses_a_fixed_non_upgrading_argument_list() {
        let command = pacman_install_command("ufw-install", Path::new("/usr/bin/pacman"), &["ufw"]);

        assert_eq!(command.program, Path::new("/usr/bin/pacman"));
        assert_eq!(command.name, "ufw-install");
        assert_eq!(command.args, ["-S", "--needed", "ufw"]);
        assert_eq!(command.privilege, Privilege::Required);
        assert!(command.interactive_io);
        assert!(
            !command
                .args
                .iter()
                .any(|arg| arg == "-Sy" || arg == "--noconfirm")
        );
    }

    #[test]
    fn simulated_package_manager_failure_is_reported_without_installing_packages() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "simplesecurity-installer-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let wrapper = directory.join("sudo-wrapper");
        let pacman = directory.join("pacman");
        fs::write(&wrapper, "#!/bin/sh\nshift\nexec \"$@\"\n").unwrap();
        fs::write(&pacman, "#!/bin/sh\nexit 9\n").unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&pacman, fs::Permissions::from_mode(0o755)).unwrap();

        let command = pacman_install_command("ufw-install", &pacman, &["ufw"]);
        let result = Runner::new(&wrapper).run_one(&command, &CancellationToken::new());

        assert_eq!(result.status, TaskStatus::Failed);
        assert_eq!(result.exit_code, Some(9));
        fs::remove_dir_all(directory).unwrap();
    }
}
