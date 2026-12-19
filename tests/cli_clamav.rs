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
            "simplesecurity-clamav-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn config(&self) -> PathBuf {
        self.0.join("config.toml")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(temp: &TestDir, scan_path: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args([
            "--tool",
            "clamav",
            "--threads",
            "2",
            "--path",
            scan_path.to_str().unwrap(),
            "--non-interactive",
            "--config",
            temp.config().to_str().unwrap(),
        ])
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("run isolated ClamAV selection")
}

#[test]
fn clamav_scan_is_selected_and_privilege_or_daemon_failure_is_saved() {
    let temp = TestDir::new();
    let target = temp.path().join("scan-only-this-directory");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("fixture.txt"), b"harmless scan fixture").unwrap();

    let output = invoke(&temp, &target);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(2), "{stdout}\n{stderr}");
    assert!(stdout.contains(&target.display().to_string()), "{stdout}");
    assert!(stdout.contains("clamav: Failed"), "{stdout}\n{stderr}");
    assert!(stdout.contains("clamav.threads requests 2"), "{stdout}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}

#[test]
fn fully_excluded_scope_is_reported_without_launching_a_scanner() {
    let temp = TestDir::new();
    let target = temp.path().join("excluded-directory");
    fs::create_dir_all(&target).unwrap();
    fs::write(
        temp.config(),
        format!("[clamav]\nexclude = [{:?}]\n", target.display().to_string()),
    )
    .unwrap();

    let output = invoke(&temp, &target);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(2), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("ClamAV inventory: 0 regular files"),
        "{stdout}"
    );
    assert!(stdout.contains("no regular files remained"), "{stdout}");
    assert!(!stderr.contains("sudo:"), "{stdout}\n{stderr}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}
