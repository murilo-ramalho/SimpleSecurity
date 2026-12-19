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
            "simplesecurity-pacman-{}-{nonce}",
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
        .args(["--tool", "pacman", "--non-interactive"])
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("run security")
}

#[test]
fn selected_pacman_integrity_check_runs_and_saves_its_report() {
    let temp = TestDir::new();
    let output = invoke(&temp);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stdout.contains("pacman: Completed") || stdout.contains("pacman: Failed"),
        "{stdout}\n{stderr}"
    );
    assert!(!stderr.contains("not implemented"), "{stderr}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}
