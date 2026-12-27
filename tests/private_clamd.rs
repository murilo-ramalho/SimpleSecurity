use simplesecurity::{
    private_clamd::{PrivateClamd, PrivateClamdSpec},
    runner::{CancellationToken, TaskStatus},
};
use std::{
    fs,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[test]
fn existing_socket_is_never_assumed_absent_or_contacted() {
    use simplesecurity::private_clamd::{ExistingSocket, existing_socket};
    use std::os::unix::net::UnixListener;
    let base = std::env::temp_dir().join(format!(
        "ss-probe-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let socket = base.join("shared.sock");
    let config = base.join("native.conf");
    fs::write(
        &config,
        format!(
            "LocalSocket {}\nLocalSocket {}\n",
            socket.display(),
            socket.display()
        ),
    )
    .unwrap();
    assert_eq!(existing_socket(&config).unwrap(), ExistingSocket::Absent);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(existing_socket(&config).unwrap(), ExistingSocket::Present);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    fs::write(
        &config,
        format!("LocalSocket {}\nTCPSocket 3310\n", socket.display()),
    )
    .unwrap();
    assert!(existing_socket(&config).is_err());
    drop(listener);
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn startup_timeout_terminates_private_child_and_removes_directory() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!(
        "ss-timeout-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let config = base.join("native.conf");
    fs::write(&config, "").unwrap();
    let program = base.join("dummy");
    fs::write(&program, "#!/bin/sh\nexec sleep 30\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let spec = PrivateClamdSpec {
        program,
        native_config: config,
        temp_base: base.clone(),
        timeout: Duration::from_millis(250),
    };
    let result = PrivateClamd::start(&spec, &CancellationToken::new()).unwrap_err();
    assert_eq!(result.status, TaskStatus::TimedOut);
    let pid = result.pid.unwrap();
    assert_eq!(unsafe { libc::kill(pid as i32, 0) }, -1);
    assert!(!fs::read_dir(&base).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("ss-clamd-")
    }));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn interruption_during_startup_cleans_up_only_the_owned_child() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!(
        "ss-cancel-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let config = base.join("native.conf");
    fs::write(&config, "").unwrap();
    let program = base.join("dummy");
    fs::write(&program, "#!/bin/sh\nexec sleep 30\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let spec = PrivateClamdSpec {
        program,
        native_config: config,
        temp_base: base.clone(),
        timeout: Duration::from_secs(10),
    };
    let token = CancellationToken::new();
    let another = token.clone();
    let cancel = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        another.cancel();
    });
    let result = PrivateClamd::start(&spec, &token).unwrap_err();
    cancel.join().unwrap();
    assert_eq!(result.status, TaskStatus::Interrupted);
    assert_eq!(unsafe { libc::kill(result.pid.unwrap() as i32, 0) }, -1);
    assert!(!fs::read_dir(&base).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("ss-clamd-")
    }));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn inactive_service_uses_owned_private_daemon_for_workers() {
    use simplesecurity::{
        report::{DaemonLifecycle, ParallelExecution, ReportStore},
        runner::{CommandSpec, Runner, TaskResult},
    };
    let base = std::env::temp_dir().join(format!(
        "ss-flow-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let db = base.join("db");
    fs::create_dir(&db).unwrap();
    fs::write(
        db.join("fixture.ndb"),
        "SimpleSecurity.Test:0:*:73696d706c6573656375726974792d746573742d66697874757265\n",
    )
    .unwrap();
    let native = base.join("clamd.conf");
    fs::write(&native, format!("DatabaseDirectory {}\n", db.display())).unwrap();
    let fixture = base.join("fixture.txt");
    fs::write(&fixture, b"simplesecurity-test-fixture").unwrap();
    let workers = [CommandSpec::new("clamav-worker-001", "/usr/bin/clamdscan")
        .args(["--fdpass"])
        .args([fixture.as_os_str()])];
    let lifecycle = DaemonLifecycle {
        inspect: CommandSpec::new("clamav-daemon-state", "/bin/sh")
            .args(["-c", "printf 'inactive\\n'"]),
        is_active: |result| (result.status == TaskStatus::Completed).then_some(false),
        private: Some(PrivateClamdSpec {
            program: "/usr/bin/clamd".into(),
            native_config: native,
            temp_base: base.clone(),
            timeout: Duration::from_secs(30),
        }),
    };
    fn aggregate(results: &[TaskResult]) -> TaskResult {
        let worker = results
            .iter()
            .find(|r| r.name == "clamav-worker-001")
            .unwrap();
        TaskResult {
            name: "clamav".into(),
            ..worker.clone()
        }
    }
    let store = ReportStore::new(base.join("reports"));
    let mut report = store.create("default", vec![], ["clamav"]).unwrap();
    report
        .execute_sequence_with_parallel(
            &Runner::default(),
            &[CommandSpec::new("clamav", "/not-run")],
            &CancellationToken::new(),
            Some(ParallelExecution {
                check_name: "clamav",
                commands: &workers,
                max_parallel: 1,
                preflight: None,
                lifecycle: Some(lifecycle),
                aggregate,
            }),
            |_| vec![],
        )
        .unwrap();
    let processes = &report.report().checks[0].processes;
    assert_eq!(
        processes
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        [
            "clamav-daemon-state",
            "clamav-private-daemon",
            "clamav-worker-001"
        ]
    );
    assert_eq!(processes[2].exit_code, Some(1));
    assert_eq!(processes[1].status, "Completed");
    assert!(!fs::read_dir(&base).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("ss-clamd-")
    }));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unavailable_systemd_uses_private_daemon_when_socket_is_absent() {
    use simplesecurity::{
        report::{DaemonLifecycle, ParallelExecution, ReportStore},
        runner::{CommandSpec, Runner, TaskResult},
    };
    let base = std::env::temp_dir().join(format!(
        "ss-flow-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let db = base.join("db");
    fs::create_dir(&db).unwrap();
    fs::write(
        db.join("fixture.ndb"),
        "SimpleSecurity.Test:0:*:73696d706c6573656375726974792d746573742d66697874757265\n",
    )
    .unwrap();
    let native = base.join("clamd.conf");
    fs::write(&native, format!("DatabaseDirectory {}\n", db.display())).unwrap();
    let fixture = base.join("fixture.txt");
    fs::write(&fixture, b"simplesecurity-test-fixture").unwrap();
    let workers = [CommandSpec::new("clamav-worker-001", "/usr/bin/clamdscan")
        .args(["--fdpass"])
        .args([fixture.as_os_str()])];
    let lifecycle = DaemonLifecycle {
        inspect: CommandSpec::new("clamav-daemon-state", "/bin/sh").args(["-c", "exit 1"]),
        is_active: |result| (result.status == TaskStatus::Completed).then_some(false),
        private: Some(PrivateClamdSpec {
            program: "/usr/bin/clamd".into(),
            native_config: native,
            temp_base: base.clone(),
            timeout: Duration::from_secs(30),
        }),
    };
    fn aggregate(results: &[TaskResult]) -> TaskResult {
        let worker = results
            .iter()
            .find(|r| r.name == "clamav-worker-001")
            .unwrap();
        TaskResult {
            name: "clamav".into(),
            ..worker.clone()
        }
    }
    let store = ReportStore::new(base.join("reports"));
    let mut report = store.create("default", vec![], ["clamav"]).unwrap();
    report
        .execute_sequence_with_parallel(
            &Runner::default(),
            &[CommandSpec::new("clamav", "/not-run")],
            &CancellationToken::new(),
            Some(ParallelExecution {
                check_name: "clamav",
                commands: &workers,
                max_parallel: 1,
                preflight: None,
                lifecycle: Some(lifecycle),
                aggregate,
            }),
            |_| vec![],
        )
        .unwrap();
    let processes = &report.report().checks[0].processes;
    assert_eq!(
        processes
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        [
            "clamav-daemon-state",
            "clamav-private-daemon",
            "clamav-worker-001"
        ]
    );
    assert_eq!(processes[2].exit_code, Some(1));
    assert_eq!(processes[1].status, "Completed");
    assert!(!fs::read_dir(&base).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("ss-clamd-")
    }));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn failed_privilege_preflight_still_stops_owned_private_daemon() {
    use simplesecurity::{
        report::{DaemonLifecycle, ParallelExecution, ReportStore},
        runner::{CommandSpec, Runner, TaskResult},
    };
    let base = std::env::temp_dir().join(format!(
        "ss-preflight-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let db = base.join("db");
    fs::create_dir(&db).unwrap();
    fs::write(
        db.join("fixture.ndb"),
        "SimpleSecurity.Test:0:*:73696d706c6573656375726974792d746573742d66697874757265\n",
    )
    .unwrap();
    let native = base.join("clamd.conf");
    fs::write(&native, format!("DatabaseDirectory {}\n", db.display())).unwrap();
    let worker_marker = base.join("worker-started");
    let workers = [CommandSpec::new("clamav-worker-001", "/bin/sh")
        .args(["-c", &format!("touch {}", worker_marker.display())])];
    let lifecycle = DaemonLifecycle {
        inspect: CommandSpec::new("clamav-daemon-state", "/bin/sh")
            .args(["-c", "printf 'inactive\\n'"]),
        is_active: |_| Some(false),
        private: Some(PrivateClamdSpec {
            program: "/usr/bin/clamd".into(),
            native_config: native,
            temp_base: base.clone(),
            timeout: Duration::from_secs(30),
        }),
    };
    fn aggregate(results: &[TaskResult]) -> TaskResult {
        let preflight = results
            .iter()
            .find(|r| r.name == "clamav-privilege-check")
            .unwrap();
        TaskResult {
            name: "clamav".into(),
            status: TaskStatus::Error,
            ..preflight.clone()
        }
    }
    let store = ReportStore::new(base.join("reports"));
    let mut report = store.create("default", vec![], ["clamav"]).unwrap();
    report
        .execute_sequence_with_parallel(
            &Runner::default(),
            &[CommandSpec::new("clamav", "/not-run")],
            &CancellationToken::new(),
            Some(ParallelExecution {
                check_name: "clamav",
                commands: &workers,
                max_parallel: 1,
                preflight: Some(CommandSpec::new("clamav-privilege-check", "/bin/false")),
                lifecycle: Some(lifecycle),
                aggregate,
            }),
            |_| vec![],
        )
        .unwrap();
    let processes = &report.report().checks[0].processes;
    assert!(!worker_marker.exists());
    assert_eq!(
        processes
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        [
            "clamav-daemon-state",
            "clamav-private-daemon",
            "clamav-privilege-check"
        ]
    );
    assert_eq!(processes[1].status, "Completed");
    assert!(!fs::read_dir(&base).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("ss-clamd-")
    }));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn cancellation_during_worker_still_stops_owned_private_daemon() {
    use simplesecurity::{
        report::{AuditStatus, DaemonLifecycle, ParallelExecution, ReportStore},
        runner::{CommandSpec, Runner, TaskResult},
    };
    let base = std::env::temp_dir().join(format!(
        "ss-worker-cancel-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let db = base.join("db");
    fs::create_dir(&db).unwrap();
    fs::write(
        db.join("fixture.ndb"),
        "SimpleSecurity.Test:0:*:73696d706c6573656375726974792d746573742d66697874757265\n",
    )
    .unwrap();
    let native = base.join("clamd.conf");
    fs::write(&native, format!("DatabaseDirectory {}\n", db.display())).unwrap();
    let marker = base.join("worker-started");
    let workers = [CommandSpec::new("clamav-worker-001", "/bin/sh")
        .args(["-c", &format!("touch {}; exec sleep 30", marker.display())])];
    let lifecycle = DaemonLifecycle {
        inspect: CommandSpec::new("clamav-daemon-state", "/bin/sh")
            .args(["-c", "printf 'inactive\\n'"]),
        is_active: |_| Some(false),
        private: Some(PrivateClamdSpec {
            program: "/usr/bin/clamd".into(),
            native_config: native,
            temp_base: base.clone(),
            timeout: Duration::from_secs(30),
        }),
    };
    fn aggregate(results: &[TaskResult]) -> TaskResult {
        let worker = results
            .iter()
            .find(|r| r.name == "clamav-worker-001")
            .unwrap();
        TaskResult {
            name: "clamav".into(),
            ..worker.clone()
        }
    }
    let token = CancellationToken::new();
    let cancel_token = token.clone();
    let cancel_marker = marker.clone();
    let canceller = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !cancel_marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        cancel_token.cancel();
    });
    let store = ReportStore::new(base.join("reports"));
    let mut report = store.create("default", vec![], ["clamav"]).unwrap();
    report
        .execute_sequence_with_parallel(
            &Runner::default(),
            &[CommandSpec::new("clamav", "/not-run")],
            &token,
            Some(ParallelExecution {
                check_name: "clamav",
                commands: &workers,
                max_parallel: 1,
                preflight: None,
                lifecycle: Some(lifecycle),
                aggregate,
            }),
            |_| vec![],
        )
        .unwrap();
    canceller.join().unwrap();
    assert!(marker.exists());
    assert_eq!(report.report().status, AuditStatus::Interrupted);
    let processes = &report.report().checks[0].processes;
    assert_eq!(processes[2].status, "Interrupted");
    assert_eq!(processes[1].name, "clamav-private-daemon");
    assert_eq!(processes[1].status, "Completed");
    assert!(!fs::read_dir(&base).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("ss-clamd-")
    }));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn private_daemon_scans_fixture_and_cleans_up_its_own_process() {
    let base = std::env::temp_dir().join(format!(
        "simplesecurity-private-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let db = base.join("db");
    fs::create_dir(&db).unwrap();
    fs::write(
        db.join("fixture.ndb"),
        "SimpleSecurity.Test:0:*:73696d706c6573656375726974792d746573742d66697874757265\n",
    )
    .unwrap();
    let file = base.join("fixture.txt");
    fs::write(&file, b"simplesecurity-test-fixture").unwrap();
    let native = base.join("clamd.conf");
    fs::write(&native, format!("DatabaseDirectory {}\n", db.display())).unwrap();
    let spec = PrivateClamdSpec {
        program: "/usr/bin/clamd".into(),
        native_config: native,
        temp_base: base.clone(),
        timeout: Duration::from_secs(30),
    };

    let daemon = PrivateClamd::start(&spec, &CancellationToken::new()).unwrap();
    let private_dir = daemon.directory().to_path_buf();
    let pid = daemon.pid().unwrap() as i32;
    assert_eq!(unsafe { libc::getpgid(pid) }, pid);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&private_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(daemon.config_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let output = Command::new("/usr/bin/clamdscan")
        .arg("--config-file")
        .arg(daemon.config_path())
        .arg("--fdpass")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("SimpleSecurity.Test"));
    assert_eq!(fs::read(&file).unwrap(), b"simplesecurity-test-fixture");
    let result = daemon.stop();
    assert_eq!(result.status, TaskStatus::Completed, "{:?}", result.error);
    assert_eq!(unsafe { libc::kill(result.pid.unwrap() as i32, 0) }, -1);
    assert!(!private_dir.exists());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn missing_daemon_output_is_reported_as_error() {
    let base = std::env::temp_dir().join(format!(
        "ss-output-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let db = base.join("db");
    fs::create_dir(&db).unwrap();
    fs::write(
        db.join("fixture.ndb"),
        "SimpleSecurity.Test:0:*:73696d706c6573656375726974792d746573742d66697874757265\n",
    )
    .unwrap();
    let native = base.join("clamd.conf");
    fs::write(&native, format!("DatabaseDirectory {}\n", db.display())).unwrap();
    let spec = PrivateClamdSpec {
        program: "/usr/bin/clamd".into(),
        native_config: native,
        temp_base: base.clone(),
        timeout: Duration::from_secs(30),
    };
    let daemon = PrivateClamd::start(&spec, &CancellationToken::new()).unwrap();
    fs::remove_file(daemon.directory().join("stdout")).unwrap();
    let result = daemon.stop();
    assert_eq!(result.status, TaskStatus::Error);
    assert!(result.error.unwrap().contains("stdout"));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn private_daemon_fails_closed_when_cancelled_or_executable_missing() {
    let token = CancellationToken::new();
    token.cancel();
    let spec = PrivateClamdSpec {
        program: "/does/not/exist".into(),
        native_config: "/does/not/exist".into(),
        temp_base: std::env::temp_dir(),
        timeout: Duration::from_secs(1),
    };
    assert_eq!(
        PrivateClamd::start(&spec, &token).unwrap_err().status,
        TaskStatus::Interrupted
    );
    assert_eq!(
        PrivateClamd::start(&spec, &CancellationToken::new())
            .unwrap_err()
            .status,
        TaskStatus::Error
    );
}
