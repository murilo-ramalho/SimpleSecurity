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
            "simplesecurity-freshclam-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn prepare_signatures(&self) -> PathBuf {
        let directory = self.path().join("signatures");
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("main.cvd"), b"isolated test fixture").unwrap();
        directory
    }

    fn config(&self, signature_directory: &std::path::Path) -> PathBuf {
        let path = self.path().join("config.toml");
        fs::write(
            &path,
            format!(
                "[clamav]\nsignature_directory = {:?}\n",
                signature_directory.display().to_string()
            ),
        )
        .unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(temp: &TestDir, config: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args([
            "--tool",
            "freshclam",
            "--non-interactive",
            "--config",
            config.to_str().unwrap(),
        ])
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("run security")
}

fn invoke_update(temp: &TestDir, config: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args([
            "--update-only",
            "--non-interactive",
            "--config",
            config.to_str().unwrap(),
        ])
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("update-state"))
        .output()
        .expect("run security update")
}

#[test]
fn freshclam_version_and_local_signature_age_are_reported_without_updating() {
    let temp = TestDir::new();
    let signature_directory = temp.prepare_signatures();
    let config = temp.config(&signature_directory);
    let output = invoke(&temp, &config);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("freshclam: Completed"),
        "{stdout}\n{stderr}"
    );
    assert!(stdout.contains("oldest main.cvd is"), "{stdout}");
    assert!(stdout.contains("warnings=0"), "{stdout}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}

#[test]
fn explicit_update_only_records_privilege_limited_attempt_without_scanning() {
    let temp = TestDir::new();
    let signature_directory = temp.prepare_signatures();
    let config = temp.config(&signature_directory);
    let output = invoke_update(&temp, &config);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(2), "{stdout}\n{stderr}");
    assert!(stdout.contains("freshclam-update:"), "{stdout}\n{stderr}");
    assert!(!stdout.contains("clamav:"), "{stdout}");
    assert!(
        temp.path()
            .join("update-state/simplesecurity/reports")
            .is_dir()
    );
}

#[test]
fn update_only_rejects_other_selected_tools_before_creating_a_report() {
    let temp = TestDir::new();
    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .args(["--update-only", "--tool", "ss", "--non-interactive"])
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("reject mixed update request");

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("only supports FreshClam"));
    assert!(!temp.path().join("state/simplesecurity/reports").exists());
}
