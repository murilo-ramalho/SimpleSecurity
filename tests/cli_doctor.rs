use std::{
    fs,
    os::unix::fs::PermissionsExt,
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
            "simplesecurity-doctor-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn config(&self, contents: &str) -> PathBuf {
        let path = self.0.join("config.toml");
        fs::write(&path, contents).unwrap();
        path
    }

    fn bin_dir(&self) -> PathBuf {
        let path = self.0.join("bin");
        fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(args: &[&str], path: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args(args)
        .env("PATH", path)
        .output()
        .expect("run security")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn doctor_reports_selected_missing_tool_and_arch_package_without_installing() {
    let temp = TestDir::new();
    let path = temp.bin_dir();
    let package_manager = path.join("pacman");
    let marker = temp.0.join("pacman-was-run");
    fs::write(
        &package_manager,
        format!("#!/bin/sh\n: > '{}'\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&package_manager, fs::Permissions::from_mode(0o755)).unwrap();
    let config = temp.config("[tools]\nufw = true\n");

    let output = invoke(
        &[
            "--doctor",
            "--config",
            config.to_str().unwrap(),
            "--tool",
            "ufw",
        ],
        &path,
    );

    assert!(output.status.success());
    let report = stdout(&output);
    assert!(report.contains("ufw: missing"), "{report}");
    assert!(report.contains("Arch package: ufw"), "{report}");
    assert!(report.contains("sudo pacman -S --needed ufw"), "{report}");
    assert!(report.contains("read-only"), "{report}");
    assert!(!report.contains("clamav:"), "{report}");
    assert!(
        !marker.exists(),
        "doctor must not invoke the package manager"
    );
}

#[test]
fn doctor_reports_a_tool_when_its_executable_is_in_path() {
    let temp = TestDir::new();
    let path = temp.bin_dir();
    let executable = path.join("ufw");
    fs::write(&executable, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    let config = temp.config("[tools]\nufw = true\n");

    let output = invoke(
        &[
            "--doctor",
            "--config",
            config.to_str().unwrap(),
            "--tool",
            "ufw",
        ],
        &path,
    );

    assert!(output.status.success());
    let report = stdout(&output);
    assert!(report.contains("ufw: available"), "{report}");
    assert!(report.contains(executable.to_str().unwrap()), "{report}");
    assert!(!report.contains("Arch package: ufw"), "{report}");
}

#[test]
fn doctor_network_profile_limits_checks_to_network_tools() {
    let temp = TestDir::new();
    let path = temp.bin_dir();
    let config = temp.config("");

    let output = invoke(
        &[
            "--doctor",
            "--network",
            "--config",
            config.to_str().unwrap(),
        ],
        &path,
    );

    assert!(output.status.success());
    let report = stdout(&output);
    assert!(report.contains("ufw:"), "{report}");
    assert!(report.contains("opensnitch:"), "{report}");
    assert!(report.contains("ss:"), "{report}");
    assert!(report.contains("systemctl:"), "{report}");
    assert!(!report.contains("clamav:"), "{report}");
    assert!(!report.contains("journalctl:"), "{report}");
}
