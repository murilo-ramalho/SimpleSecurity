use std::path::PathBuf;

use simplesecurity::{
    report::Finding,
    runner::{CommandSpec, Privilege},
};

use crate::config::Profile;

pub const FULL_PROFILE_MINIMUM_HOURS: u32 = 7 * 24;
pub const AUTH_FACILITIES: &str = "auth,authpriv";

pub fn effective_window_hours(profile: Profile, configured_hours: u32) -> u32 {
    if profile == Profile::Full {
        configured_hours.max(FULL_PROFILE_MINIMUM_HOURS)
    } else {
        configured_hours
    }
}

pub fn authentication_events_command(program: PathBuf, since_hours: u32) -> CommandSpec {
    let since = format!("--since={since_hours} hours ago");
    let facilities = format!("--facility={AUTH_FACILITIES}");
    CommandSpec::new("journalctl", program)
        .args(["--no-pager", "--system", "--output=short-iso"])
        .args([facilities, since])
        .privileged(Privilege::Required)
}

pub fn classify_authentication_events(
    _result: &simplesecurity::runner::TaskResult,
) -> Vec<Finding> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::runner::{TaskResult, TaskStatus};
    use std::time::Duration;

    #[test]
    fn command_reads_only_system_auth_facilities_for_the_requested_window() {
        let command = authentication_events_command(PathBuf::from("/usr/bin/journalctl"), 36);

        assert_eq!(command.name, "journalctl");
        assert_eq!(command.program, PathBuf::from("/usr/bin/journalctl"));
        assert_eq!(
            command.args,
            [
                "--no-pager",
                "--system",
                "--output=short-iso",
                "--facility=auth,authpriv",
                "--since=36 hours ago",
            ]
        );
        assert_eq!(command.privilege, Privilege::Required);
    }

    #[test]
    fn default_profile_uses_configured_hours_and_full_profile_covers_at_least_seven_days() {
        assert_eq!(effective_window_hours(Profile::Default, 24), 24);
        assert_eq!(effective_window_hours(Profile::Default, 48), 48);
        assert_eq!(effective_window_hours(Profile::Full, 24), 168);
        assert_eq!(effective_window_hours(Profile::Full, 240), 240);
    }

    #[test]
    fn auth_log_entries_are_evidence_not_automatic_findings() {
        let result = TaskResult {
            name: "journalctl".into(),
            status: TaskStatus::Completed,
            pid: Some(123),
            exit_code: Some(0),
            duration: Duration::from_millis(1),
            stdout: b"2026-12-18T10:00:00+00:00 host sshd[50]: Accepted publickey\n".to_vec(),
            stderr: Vec::new(),
            error: None,
        };

        assert!(classify_authentication_events(&result).is_empty());
    }
}
