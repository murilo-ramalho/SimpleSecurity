use std::path::PathBuf;

use simplesecurity::{report::Finding, runner::CommandSpec};

pub fn active_services_command(program: PathBuf) -> CommandSpec {
    CommandSpec::new("systemctl", program).args([
        "--no-pager",
        "--no-legend",
        "--plain",
        "--type=service",
        "--state=active",
        "list-units",
    ])
}

pub fn classify_active_services(_result: &simplesecurity::runner::TaskResult) -> Vec<Finding> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::runner::{Privilege, TaskResult, TaskStatus};
    use std::time::Duration;

    #[test]
    fn command_lists_only_active_services_without_elevation_or_pager() {
        let command = active_services_command(PathBuf::from("/usr/bin/systemctl"));

        assert_eq!(command.name, "systemctl");
        assert_eq!(command.program, PathBuf::from("/usr/bin/systemctl"));
        assert_eq!(
            command.args,
            [
                "--no-pager",
                "--no-legend",
                "--plain",
                "--type=service",
                "--state=active",
                "list-units",
            ]
        );
        assert_eq!(command.privilege, Privilege::None);
    }

    #[test]
    fn active_services_are_evidence_not_automatic_findings() {
        let result = TaskResult {
            name: "systemctl".into(),
            status: TaskStatus::Completed,
            pid: Some(123),
            exit_code: Some(0),
            duration: Duration::from_millis(1),
            stdout: b"sshd.service loaded active running OpenSSH server\n".to_vec(),
            stderr: Vec::new(),
            error: None,
        };

        assert!(classify_active_services(&result).is_empty());
    }
}
