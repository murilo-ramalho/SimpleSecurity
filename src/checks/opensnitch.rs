use std::path::PathBuf;

use simplesecurity::{
    report::{Finding, FindingSeverity},
    runner::{CommandSpec, TaskResult, TaskStatus},
};

pub const SERVICE_UNIT: &str = "opensnitchd.service";

pub fn service_status_command(program: PathBuf) -> CommandSpec {
    CommandSpec::new("opensnitch", program).args([
        "show",
        "--property=LoadState",
        "--property=ActiveState",
        "--value",
        SERVICE_UNIT,
    ])
}

pub fn classify_service_output(
    result: &TaskResult,
    paths: &simplesecurity::report::OutputArtifacts,
) -> Result<Vec<Finding>, String> {
    if result.status != TaskStatus::Completed {
        return Ok(Vec::new());
    }
    let mut states = Vec::with_capacity(2);
    super::read_output_lines(&paths.stdout, true, |line| {
        let state = line.text().trim();
        if states.len() < 2 && !state.is_empty() {
            let mut state = state.to_owned();
            if line.is_truncated() {
                state.push('…');
            }
            states.push(state);
        }
    })?;
    let mut states = states.iter().map(String::as_str);
    Ok(service_findings(states.next(), states.next()))
}

#[cfg(test)]
fn classify_service_status(result: &TaskResult) -> Vec<Finding> {
    if result.status != TaskStatus::Completed {
        return Vec::new();
    }
    let output = String::from_utf8_lossy(&result.stdout);
    let mut states = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    service_findings(states.next(), states.next())
}

fn service_findings(load_state: Option<&str>, active_state: Option<&str>) -> Vec<Finding> {
    match (load_state, active_state) {
        (Some("not-found"), _) => vec![Finding::new(
            FindingSeverity::Warning,
            "OpenSnitch service unit was not found; outbound filtering was not verified.",
        )],
        (_, Some("active")) => Vec::new(),
        (_, Some("inactive")) => vec![Finding::new(
            FindingSeverity::Warning,
            "OpenSnitch daemon is inactive; outbound filtering was not verified.",
        )],
        (_, Some("failed")) => vec![Finding::new(
            FindingSeverity::Warning,
            "OpenSnitch daemon is failed; review its service state and logs.",
        )],
        (_, Some(state)) => vec![Finding::new(
            FindingSeverity::Warning,
            format!("OpenSnitch returned an unrecognized service state ({state})."),
        )],
        _ => vec![Finding::new(
            FindingSeverity::Warning,
            "OpenSnitch returned no service state; outbound filtering was not verified.",
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::runner::Privilege;
    use std::time::Duration;

    fn result(stdout: &[u8], status: TaskStatus) -> TaskResult {
        TaskResult {
            name: "opensnitch".into(),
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
    fn command_reads_the_arch_daemon_unit_without_elevation() {
        let command = service_status_command(PathBuf::from("/usr/bin/systemctl"));

        assert_eq!(command.name, "opensnitch");
        assert_eq!(command.program, PathBuf::from("/usr/bin/systemctl"));
        assert_eq!(
            command.args,
            [
                "show",
                "--property=LoadState",
                "--property=ActiveState",
                "--value",
                SERVICE_UNIT,
            ]
        );
        assert_eq!(command.privilege, Privilege::None);
    }

    #[test]
    fn active_daemon_has_no_finding() {
        assert!(
            classify_service_status(&result(b"loaded\nactive\n", TaskStatus::Completed)).is_empty()
        );
    }

    #[test]
    fn inactive_or_missing_daemon_is_a_warning_not_a_threat() {
        for output in [b"loaded\ninactive\n".as_slice(), b"not-found\ninactive\n"] {
            let findings = classify_service_status(&result(output, TaskStatus::Completed));

            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].severity, FindingSeverity::Warning);
            assert!(findings[0].message.contains("not verified"));
        }
    }

    #[test]
    fn failed_query_is_not_reinterpreted_as_a_service_warning() {
        assert!(
            classify_service_status(&result(b"loaded\ninactive\n", TaskStatus::Failed)).is_empty()
        );
    }
}
