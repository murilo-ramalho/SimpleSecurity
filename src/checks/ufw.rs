use std::path::PathBuf;

use simplesecurity::{
    report::{Finding, FindingSeverity},
    runner::{CommandSpec, Privilege, TaskResult, TaskStatus},
};

pub fn status_command(program: PathBuf) -> CommandSpec {
    CommandSpec::new("ufw", program)
        .args(["status", "verbose"])
        .privileged(Privilege::Required)
}

pub fn classify_status(result: &TaskResult) -> Vec<Finding> {
    if result.status != TaskStatus::Completed {
        return Vec::new();
    }
    let status = String::from_utf8_lossy(&result.stdout)
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("status")
                .then(|| value.trim().to_ascii_lowercase())
        });
    match status.as_deref() {
        Some("active") => Vec::new(),
        Some("inactive") => vec![Finding::new(
            FindingSeverity::Warning,
            "UFW reports inactive; this does not establish that no other firewall is active.",
        )],
        Some(_) | None => vec![Finding::new(
            FindingSeverity::Warning,
            "UFW returned an unrecognized status; review its output and firewall configuration.",
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn result(stdout: &[u8], status: TaskStatus) -> TaskResult {
        TaskResult {
            name: "ufw".into(),
            status,
            pid: Some(123),
            exit_code: Some(0),
            duration: Duration::from_millis(1),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            error: None,
        }
    }

    #[test]
    fn command_is_a_read_only_status_query_and_requests_privilege_for_ufw_only() {
        let command = status_command(PathBuf::from("/usr/bin/ufw"));

        assert_eq!(command.program, PathBuf::from("/usr/bin/ufw"));
        assert_eq!(command.args, ["status", "verbose"]);
        assert_eq!(command.privilege, Privilege::Required);
    }

    #[test]
    fn active_status_has_no_finding() {
        assert!(classify_status(&result(b"Status: active\n", TaskStatus::Completed)).is_empty());
    }

    #[test]
    fn inactive_status_is_a_warning_not_a_threat() {
        let findings = classify_status(&result(b"Status: inactive\n", TaskStatus::Completed));

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Warning);
        assert!(findings[0].message.contains("no other firewall"));
    }

    #[test]
    fn unknown_successful_status_is_a_warning_not_a_threat() {
        let findings = classify_status(&result(b"Status: unavailable\n", TaskStatus::Completed));

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Warning);
    }

    #[test]
    fn failed_command_is_not_reinterpreted_as_a_status_finding() {
        assert!(classify_status(&result(b"Status: inactive\n", TaskStatus::Failed)).is_empty());
    }
}
