use std::path::PathBuf;

use simplesecurity::{
    report::{Finding, FindingSeverity},
    runner::{CommandSpec, TaskResult, TaskStatus},
};

pub fn package_integrity_command(program: PathBuf) -> CommandSpec {
    CommandSpec::new("pacman", program).args(["--color=never", "-Qkk"])
}

pub fn classify_integrity_result(result: &TaskResult) -> Vec<Finding> {
    if !matches!(result.status, TaskStatus::Completed | TaskStatus::Failed) {
        return Vec::new();
    }

    let has_integrity_warning = [&result.stdout, &result.stderr].into_iter().any(|output| {
        String::from_utf8_lossy(output).lines().any(|line| {
            line.trim_start()
                .to_ascii_lowercase()
                .starts_with("warning:")
        })
    });

    if has_integrity_warning {
        vec![Finding::new(
            FindingSeverity::Warning,
            "Pacman reported package file differences or inaccessible metadata; review the captured output.",
        )]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::runner::Privilege;
    use std::time::Duration;

    fn result(stdout: &[u8], stderr: &[u8], status: TaskStatus) -> TaskResult {
        TaskResult {
            name: "pacman".into(),
            status,
            pid: Some(123),
            exit_code: Some(0),
            duration: Duration::from_millis(1),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            error: None,
        }
    }

    #[test]
    fn command_checks_installed_package_files_without_mutation_or_elevation() {
        let command = package_integrity_command(PathBuf::from("/usr/bin/pacman"));

        assert_eq!(command.name, "pacman");
        assert_eq!(command.program, PathBuf::from("/usr/bin/pacman"));
        assert_eq!(command.args, ["--color=never", "-Qkk"]);
        assert_eq!(command.privilege, Privilege::None);
    }

    #[test]
    fn pacman_integrity_warning_is_a_warning_not_a_threat() {
        let findings = classify_integrity_result(&result(
            b"warning: openssh: /etc/ssh/sshd_config (Modification time mismatch)\n",
            b"",
            TaskStatus::Completed,
        ));

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Warning);
        assert!(findings[0].message.contains("review the captured output"));
    }

    #[test]
    fn clean_output_has_no_finding_and_nonzero_warning_output_is_preserved() {
        assert!(
            classify_integrity_result(&result(
                b"pacman: 0 altered files\n",
                b"",
                TaskStatus::Completed,
            ))
            .is_empty()
        );
        let findings = classify_integrity_result(&result(
            b"warning: package: /etc/example (mismatch)\n",
            b"",
            TaskStatus::Failed,
        ));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Warning);
    }
}
