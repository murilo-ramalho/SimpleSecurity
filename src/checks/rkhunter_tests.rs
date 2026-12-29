use super::classify_output;
use simplesecurity::{
    report::{FindingSeverity, OutputArtifacts},
    runner::{TaskResult, TaskStatus},
};
use std::{
    fs,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "simplesecurity-rkhunter-output-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }

    fn write_output(&self, stdout: &[u8], stderr: &[u8]) -> OutputArtifacts {
        let stdout_path = self.0.join("stdout.bin");
        let stderr_path = self.0.join("stderr.bin");
        fs::write(&stdout_path, stdout).unwrap();
        fs::write(&stderr_path, stderr).unwrap();
        OutputArtifacts {
            stdout: stdout_path,
            stderr: stderr_path,
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn result(status: TaskStatus, exit_code: i32) -> TaskResult {
    TaskResult {
        name: "rkhunter".into(),
        status,
        pid: None,
        exit_code: Some(exit_code),
        duration: Duration::ZERO,
        stdout: Vec::new(),
        stderr: Vec::new(),
        error: None,
    }
}

#[test]
fn classifies_warning_marker_at_end_of_large_output() {
    let temp = TestDir::new();
    let mut stdout = b"Ordinary test checked.\n".repeat(12000);
    stdout.extend_from_slice(b"  Test of local configuration           [ Warning ]\n");
    let outputs = temp.write_output(&stdout, b"");
    let findings = classify_output(&result(TaskStatus::Completed, 0), &outputs).unwrap();
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .all(|finding| finding.severity == FindingSeverity::Warning)
    );
}

#[test]
fn classifies_warning_in_stderr_without_treating_failed_execution_as_clean() {
    let temp = TestDir::new();
    let outputs = temp.write_output(b"", b"  Warning: configured file could not be verified\n");
    let findings = classify_output(&result(TaskStatus::Failed, 1), &outputs).unwrap();
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .all(|finding| finding.severity == FindingSeverity::Warning)
    );
}

#[test]
fn keeps_clean_output_and_neutral_found_marker_free_of_findings() {
    let temp = TestDir::new();
    let outputs = temp.write_output(
        b"  Test passed [ OK ]\n  Command needed by this check [ Found ]\n",
        b"",
    );
    assert!(
        classify_output(&result(TaskStatus::Completed, 0), &outputs)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn keeps_unexplained_nonzero_exit_as_execution_failure_without_fabricating_a_finding() {
    let temp = TestDir::new();
    let outputs = temp.write_output(b"", b"Invalid or missing configuration\n");
    assert!(
        classify_output(&result(TaskStatus::Failed, 1), &outputs)
            .unwrap()
            .is_empty()
    );
}
