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
            std::env::temp_dir().join(format!("simplesecurity-ss-{}-{nonce}", std::process::id()));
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

fn invoke(args: &[&str], temp: &TestDir) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args(args)
        .env("PATH", temp.path())
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .output()
        .expect("run security")
}

#[test]
fn selected_ss_check_runs_without_privileges_and_saves_its_report() {
    let temp = TestDir::new();
    let output = invoke(&["--tool", "ss", "--non-interactive"], &temp);

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ss: Completed"), "{stdout}");
    assert!(stdout.contains("skipped=0"), "{stdout}");
    assert!(temp.path().join("state/simplesecurity/reports").is_dir());
}

#[test]
fn selected_ss_and_ufw_checks_run_in_order_and_share_a_report() {
    let temp = TestDir::new();
    let output = invoke(
        &["--tool", "ss", "--tool", "ufw", "--non-interactive"],
        &temp,
    );

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let ss_position = stdout.find("ss: Completed").expect(&stdout);
    let ufw_install_position = stdout.find("ufw-install: Skipped").expect(&stdout);
    let ufw_position = stdout.find("ufw: Skipped").expect(&stdout);
    assert!(ss_position < ufw_install_position && ufw_install_position < ufw_position);
    assert!(stdout.contains("completed=1"), "{stdout}");
    assert!(stdout.contains("skipped=2"), "{stdout}");

    let reports = fs::read_dir(temp.path().join("state/simplesecurity/reports"))
        .unwrap()
        .count();
    assert_eq!(reports, 1);
}
