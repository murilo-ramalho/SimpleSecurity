use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "simplesecurity-auth-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn config(&self) -> PathBuf {
        let path = self.0.join("config.toml");
        fs::write(&path, "[journalctl]\nsince_hours = 36\n").unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(temp: &TestDir, config: PathBuf) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args([
            "--tool",
            "loginctl",
            "--tool",
            "journalctl",
            "--non-interactive",
            "--config",
            config.to_str().unwrap(),
        ])
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("run security")
}

#[test]
fn selected_login_sessions_and_auth_logs_share_a_partial_report() {
    let temp = TestDir::new();
    let output = invoke(&temp, temp.config());

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("loginctl:"), "{stdout}");
    assert!(stdout.contains("journalctl:"), "{stdout}");
    assert!(stdout.contains("last 36 hours"), "{stdout}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}
