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
        let path =
            std::env::temp_dir().join(format!("simplesecurity-ufw-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn bin_dir(&self) -> PathBuf {
        let path = self.0.join("bin");
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn config(&self) -> PathBuf {
        let path = self.0.join("config.toml");
        fs::write(&path, "[tools]\nufw = true\n").unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(args: &[&str], temp: &TestDir, path: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args(args)
        .env("PATH", path)
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("run security")
}

#[test]
fn non_interactive_missing_ufw_skips_check_and_saves_report() {
    let temp = TestDir::new();
    let path = temp.bin_dir();
    let config = temp.config();

    let output = invoke(
        &[
            "--tool",
            "ufw",
            "--non-interactive",
            "--config",
            config.to_str().unwrap(),
        ],
        &temp,
        &path,
    );

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ufw-install: Skipped"), "{stdout}");
    assert!(stdout.contains("ufw: Skipped"), "{stdout}");
    assert!(stdout.contains("ufw package is missing"), "{stdout}");
    assert!(stdout.contains("skipped=2"), "{stdout}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}

#[test]
fn multiple_implemented_checks_are_refused_until_sequence_execution_is_available() {
    let temp = TestDir::new();
    let path = temp.bin_dir();
    let config = temp.config();

    let output = invoke(
        &[
            "--tool",
            "ufw",
            "--tool",
            "ss",
            "--config",
            config.to_str().unwrap(),
        ],
        &temp,
        &path,
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("one implemented check"));
    assert!(!temp.path().join("state/simplesecurity/reports").exists());
}

#[test]
fn configuration_with_only_ufw_enabled_runs_that_selected_check() {
    let temp = TestDir::new();
    let path = temp.bin_dir();
    let config = temp.path().join("config.toml");
    fs::write(
        &config,
        "[tools]\nfreshclam = false\nclamav = false\nrkhunter = false\nlynis = false\npacman = false\nufw = true\nopensnitch = false\nss = false\nsystemctl = false\nloginctl = false\njournalctl = false\n",
    )
    .unwrap();

    let output = invoke(
        &["--non-interactive", "--config", config.to_str().unwrap()],
        &temp,
        &path,
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stdout).contains("ufw: Skipped"));
}
