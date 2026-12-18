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
            "simplesecurity-network-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(temp: &TestDir) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args(["--network", "--non-interactive"])
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("run security")
}

#[test]
fn network_profile_runs_all_implemented_checks_and_saves_partial_results() {
    let temp = TestDir::new();
    let output = invoke(&temp);

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Profile: network"), "{stdout}");
    assert!(stdout.contains("ufw-install: Skipped"), "{stdout}");
    assert!(stdout.contains("ufw:"), "{stdout}");
    assert!(stdout.contains("opensnitch-install: Skipped"), "{stdout}");
    assert!(stdout.contains("opensnitch:"), "{stdout}");
    assert!(stdout.contains("ss: Completed"), "{stdout}");
    assert!(stdout.contains("systemctl: Failed"), "{stdout}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}
