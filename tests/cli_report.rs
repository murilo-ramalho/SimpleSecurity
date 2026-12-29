use simplesecurity::{
    report::ReportStore,
    runner::{TaskResult, TaskStatus},
};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "simplesecurity-cli-report-{}-{nonce}",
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

#[test]
fn report_command_explains_when_no_report_exists() {
    let temp = TestDir::new();
    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .arg("--report")
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .env("HOME", temp.path())
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "No reports found.\n"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn report_command_displays_latest_summary_without_running_audit_tools() {
    let temp = TestDir::new();
    let state_home = temp.path().join("state");
    let store = ReportStore::new(state_home.join("simplesecurity/reports"));
    let mut report = store
        .create("network", vec!["/proc".into()], ["ss"])
        .unwrap();
    report.start_check("ss", Some(123)).unwrap();
    report
        .record_result(
            &TaskResult {
                name: "ss".into(),
                status: TaskStatus::Completed,
                pid: Some(123),
                exit_code: Some(0),
                duration: Duration::from_millis(9),
                stdout: b"LISTEN 127.0.0.1:22".to_vec(),
                stderr: vec![],
                error: None,
            },
            vec![],
        )
        .unwrap();
    report.complete().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .arg("--report")
        .env("XDG_STATE_HOME", &state_home)
        .env("HOME", temp.path())
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Profile: network"));
    assert!(stdout.contains("LISTEN 127.0.0.1:22"));
    assert!(stdout.contains("threats=0, warnings=0, errors=0, completed=1"));
    assert!(output.stderr.is_empty());
}

#[test]
fn report_command_streams_an_artifact_larger_than_its_address_space() {
    let temp = TestDir::new();
    let state_home = temp.path().join("state");
    let store = ReportStore::new(state_home.join("simplesecurity/reports"));
    let mut report = store.create("network", vec![], ["ss"]).unwrap();
    report
        .record_result(
            &TaskResult {
                name: "ss".into(),
                status: TaskStatus::Completed,
                pid: None,
                exit_code: Some(0),
                duration: Duration::ZERO,
                stdout: vec![],
                stderr: vec![],
                error: None,
            },
            vec![],
        )
        .unwrap();
    let check = &report.report().checks[0];
    let mut artifact = fs::File::create(
        report
            .report_dir()
            .join(check.stdout_file.as_ref().unwrap()),
    )
    .unwrap();
    let block = [b'a'; 8192];
    let blocks = 40 * 1024 * 1024 / block.len();
    artifact.write_all(&block[..8191]).unwrap();
    artifact.write_all("🦀".as_bytes()).unwrap();
    for _ in 0..blocks {
        artifact.write_all(&block).unwrap();
    }
    artifact
        .write_all(b"\r\nlast: \x1b[0m\xff\n\nunterminated\r")
        .unwrap();
    drop(artifact);
    report.complete().unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_security"));
    command
        .arg("--report")
        .env("XDG_STATE_HOME", &state_home)
        .env("HOME", temp.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setrlimit only sets the address-space limit of this child before exec.
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 32 * 1024 * 1024,
                rlim_max: 32 * 1024 * 1024,
            };
            if libc::setrlimit(libc::RLIMIT_AS, &limit) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    let mut child = command.spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let body = (|| -> io::Result<()> {
        let mut line = String::new();
        while line != "  stdout:\n" {
            line.clear();
            if (&mut stdout).take(4096).read_line(&mut line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "no stdout artifact",
                ));
            }
        }
        let mut indent = [0; 4];
        stdout.read_exact(&mut indent)?;
        assert_eq!(&indent, b"    ");
        let mut decoded = [0; 8192];
        stdout.read_exact(&mut decoded[..8191])?;
        assert_eq!(decoded[..8191], block[..8191]);
        let mut crab = [0; 4];
        stdout.read_exact(&mut crab)?;
        assert_eq!(&crab, "🦀".as_bytes());
        for _ in 0..blocks {
            stdout.read_exact(&mut decoded)?;
            assert_eq!(decoded, block);
        }
        let end = "\n    last: \\x1b[0m�\n    \n    unterminated\\x0d\n";
        stdout.read_exact(&mut decoded[..end.len()])?;
        assert_eq!(&decoded[..end.len()], end.as_bytes());
        assert_eq!(stdout.read(&mut decoded)?, 0);
        Ok(())
    })();
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "report failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    body.unwrap();
}

#[test]
fn report_option_rejects_combination_with_an_audit_profile() {
    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .args(["--report", "--network"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
}

#[test]
fn report_command_uses_home_state_directory_when_xdg_state_home_is_missing() {
    let temp = TestDir::new();
    let home = temp.path().join("home");
    let store = ReportStore::new(home.join(".local/state/simplesecurity/reports"));
    let mut report = store
        .create("home-fallback", vec![], std::iter::empty::<String>())
        .unwrap();
    report.complete().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .arg("--report")
        .env_remove("XDG_STATE_HOME")
        .env("HOME", &home)
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Profile: home-fallback"));
}

#[test]
fn report_command_rejects_relative_xdg_state_home() {
    let temp = TestDir::new();
    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .arg("--report")
        .env("XDG_STATE_HOME", "relative-state")
        .env("HOME", temp.path())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be an absolute path"));
}
