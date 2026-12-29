use simplesecurity::report::{AuditStatus, CheckStatus, ReportStore};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "simplesecurity-rkhunter-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn missing_rkhunter_preserves_partial_audit_without_using_path_or_prompting() {
    if Path::new("/usr/bin/rkhunter").exists() {
        return;
    }

    let temp = TestDir::new();
    let fake = temp.path().join("rkhunter");
    fs::write(&fake, "#!/bin/sh\nprintf 'fake-rkhunter-was-executed\\n'\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();

    let state = temp.path().join("state");
    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .args(["--tool", "rkhunter", "--tool", "ss", "--non-interactive"])
        .env("PATH", temp.path())
        .env("HOME", temp.path())
        .env("XDG_CONFIG_HOME", temp.path().join("config"))
        .env("XDG_STATE_HOME", &state)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(2), "{stdout}\n{stderr}");
    assert!(!stdout.contains("fake-rkhunter-was-executed"), "{stdout}");
    assert!(!stdout.contains("[y/N]"), "{stdout}");

    let store = ReportStore::new(state.join("simplesecurity/reports"));
    let report = store
        .latest()
        .unwrap()
        .unwrap_or_else(|| panic!("audit must save its report: {stdout}\n{stderr}"));
    assert_eq!(report.status, AuditStatus::Completed);
    assert_eq!(report.summary.skipped, 2);
    assert_eq!(report.summary.completed, 1);
    assert_eq!(report.summary.threats, 0);
    assert_eq!(
        report
            .checks
            .iter()
            .map(|check| (check.name.as_str(), check.status))
            .collect::<Vec<_>>(),
        [
            ("rkhunter-install", CheckStatus::Skipped),
            ("rkhunter", CheckStatus::Skipped),
            ("ss", CheckStatus::Completed),
        ]
    );
    assert!(
        report.checks[1]
            .note
            .as_deref()
            .is_some_and(|reason| reason.contains("non-interactive"))
    );
}
