use std::path::PathBuf;

use simplesecurity::{report::Finding, runner::CommandSpec};

pub fn sessions_command(program: PathBuf) -> CommandSpec {
    CommandSpec::new("loginctl", program).args(["--no-pager", "--no-legend", "list-sessions"])
}

pub fn classify_sessions(_result: &simplesecurity::runner::TaskResult) -> Vec<Finding> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::runner::{Privilege, TaskResult, TaskStatus};
    use std::time::Duration;

    #[test]
    fn command_lists_current_sessions_without_elevation_or_pager() {
        let command = sessions_command(PathBuf::from("/usr/bin/loginctl"));

        assert_eq!(command.name, "loginctl");
        assert_eq!(command.program, PathBuf::from("/usr/bin/loginctl"));
        assert_eq!(command.args, ["--no-pager", "--no-legend", "list-sessions"]);
        assert_eq!(command.privilege, Privilege::None);
    }

    #[test]
    fn a_listed_session_is_not_automatically_a_finding() {
        let result = TaskResult {
            name: "loginctl".into(),
            status: TaskStatus::Completed,
            pid: Some(123),
            exit_code: Some(0),
            duration: Duration::from_millis(1),
            stdout: b"3 1000 murilo seat0 tty2\n".to_vec(),
            stderr: Vec::new(),
            error: None,
        };

        assert!(classify_sessions(&result).is_empty());
    }
}
