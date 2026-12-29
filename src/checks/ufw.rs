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

pub fn classify_status_output(
    result: &TaskResult,
    paths: &simplesecurity::report::OutputArtifacts,
) -> Result<Vec<Finding>, String> {
    if result.status != TaskStatus::Completed {
        return Ok(Vec::new());
    }
    std::fs::File::open(&paths.stdout)
        .and_then(read_status)
        .map(status_findings)
        .map_err(|error| format!("cannot classify output {}: {error}", paths.stdout.display()))
}

#[derive(Default)]
struct StatusToken {
    bytes: [u8; 8],
    len: usize,
    ended: bool,
    invalid: bool,
}

impl StatusToken {
    fn push(&mut self, text: &str) {
        let word = text.trim();
        if self.len > 0 && text.starts_with(char::is_whitespace) {
            self.ended = true;
        }
        if !self.invalid && !word.is_empty() {
            if self.ended || word.len() > self.bytes.len() - self.len {
                self.invalid = true;
            } else {
                self.bytes[self.len..self.len + word.len()].copy_from_slice(word.as_bytes());
                self.len += word.len();
                self.ended = text.ends_with(char::is_whitespace);
            }
        }
    }

    fn is(&self, token: &[u8]) -> bool {
        !self.invalid && self.bytes[..self.len].eq_ignore_ascii_case(token)
    }
}

fn read_status(reader: impl std::io::Read) -> std::io::Result<Option<&'static str>> {
    let mut key = StatusToken::default();
    let mut value = StatusToken::default();
    let mut has_colon = false;
    let mut status = None;
    simplesecurity::output::visit_text(reader, |text| {
        for part in text.split_inclusive('\n') {
            if status.is_some() {
                break;
            }
            if has_colon {
                value.push(part);
            } else if let Some((name, rest)) = part.split_once(':') {
                key.push(name);
                value.push(rest);
                has_colon = true;
            } else {
                key.push(part);
            }
            if part.ends_with('\n') {
                status = status_value(&key, &value, has_colon);
                key = StatusToken::default();
                value = StatusToken::default();
                has_colon = false;
            }
        }
        Ok(())
    })?;
    Ok(status.or_else(|| status_value(&key, &value, has_colon)))
}

fn status_value(key: &StatusToken, value: &StatusToken, has_colon: bool) -> Option<&'static str> {
    if !has_colon || !key.is(b"status") {
        return None;
    }
    if value.is(b"active") {
        Some("active")
    } else if value.is(b"inactive") {
        Some("inactive")
    } else {
        Some("")
    }
}

#[cfg(test)]
fn classify_status(result: &TaskResult) -> Vec<Finding> {
    if result.status != TaskStatus::Completed {
        return Vec::new();
    }
    status_findings(read_status(result.stdout.as_slice()).unwrap())
}

fn status_findings(status: Option<&str>) -> Vec<Finding> {
    match status {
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
    fn preserves_status_tokens_across_long_whitespace_and_read_boundaries() {
        let mut output = vec![b' '; 8190];
        output.extend_from_slice(b"StaTus");
        output.extend(std::iter::repeat_n(b' ', 16384));
        output.push(b':');
        output.extend(std::iter::repeat_n(b' ', 16384));
        output.extend_from_slice(b"INACTIVE\r\nStatus: active");
        assert_eq!(read_status(output.as_slice()).unwrap(), Some("inactive"));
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
