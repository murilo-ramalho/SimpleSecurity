use simplesecurity::{
    report::*,
    runner::{CancellationToken, CommandSpec, Runner, TaskResult, TaskStatus},
};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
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
            "simplesecurity-report-{}-{nonce}",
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

fn store(temp: &TestDir) -> ReportStore {
    ReportStore::new(temp.path().join("state/simplesecurity/reports"))
}

fn task_result(name: &str, status: TaskStatus, stdout: &[u8], stderr: &[u8]) -> TaskResult {
    TaskResult {
        name: name.to_owned(),
        status,
        pid: Some(1234),
        exit_code: Some(if status == TaskStatus::Completed {
            0
        } else {
            1
        }),
        duration: Duration::from_millis(42),
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
        error: None,
    }
}

#[test]
fn creates_private_report_and_persists_initial_pending_checks() {
    let temp = TestDir::new();
    let store = store(&temp);
    let report = store
        .create("default", vec!["/etc".into()], ["clamav", "ss"])
        .unwrap();

    assert_eq!(report.report().status, AuditStatus::Running);
    assert_eq!(report.report().checks.len(), 2);
    assert!(
        report
            .report()
            .checks
            .iter()
            .all(|check| check.status == CheckStatus::Pending)
    );
    assert_eq!(
        fs::metadata(report.report_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(report.report_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let persisted = store.latest().unwrap().unwrap();
    assert_eq!(persisted.id, report.report().id);
    assert_eq!(persisted.status, AuditStatus::Running);
}

#[test]
fn stores_full_stdout_and_stderr_as_private_binary_artifacts() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store.create("default", vec![], ["clamav"]).unwrap();
    let stdout = b"scan output\0\xff";
    let stderr = b"warning\n";

    report.start_check("clamav", Some(1234)).unwrap();
    report
        .record_result(
            &task_result("clamav", TaskStatus::Completed, stdout, stderr),
            vec![],
        )
        .unwrap();

    let record = &report.report().checks[0];
    let stdout_path = report
        .report_dir()
        .join(record.stdout_file.as_ref().unwrap());
    let stderr_path = report
        .report_dir()
        .join(record.stderr_file.as_ref().unwrap());
    assert_eq!(fs::read(&stdout_path).unwrap(), stdout);
    assert_eq!(fs::read(&stderr_path).unwrap(), stderr);
    assert_eq!(
        fs::metadata(stdout_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(stderr_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        store.latest().unwrap().unwrap().checks[0].status,
        CheckStatus::Completed
    );
}

#[test]
fn subprocess_output_is_available_in_report_before_process_exits() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["stream"]).unwrap();
    let directory = report.report_dir().to_path_buf();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let worker = std::thread::spawn(move || {
        report
            .execute_sequence(
                &Runner::default(),
                &[shell_task(
                    "stream",
                    "printf first; printf problem >&2; sleep 30",
                )],
                &task_cancel,
                |_| vec![],
            )
            .unwrap();
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let stdout = directory.join("check-000-stdout.bin");
    let stderr = directory.join("check-000-stderr.bin");
    let mut observed = false;
    while std::time::Instant::now() < deadline {
        if fs::read(&stdout).ok().as_deref() == Some(b"first")
            && fs::read(&stderr).ok().as_deref() == Some(b"problem")
        {
            observed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    cancel.cancel();
    worker.join().unwrap();
    assert!(
        observed,
        "both streams must be persisted while the process is running"
    );
    assert_eq!(fs::read(stdout).unwrap(), b"first");
    assert_eq!(fs::read(stderr).unwrap(), b"problem");
}

#[test]
fn recorded_streams_keep_full_artifacts_and_classify_the_end_without_retaining_output() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["stream"]).unwrap();
    let command = shell_task(
        "stream",
        "head -c 8388608 /dev/zero; printf 'last stdout'; \
         head -c 8388608 /dev/zero >&2; printf 'last warning' >&2",
    );
    let result = report
        .execute_recorded_streamed(
            &Runner::default(),
            &command,
            &CancellationToken::new(),
            |result, paths| {
                assert_eq!(result.status, TaskStatus::Completed);
                assert!(result.stdout.is_empty());
                assert!(result.stderr.is_empty());
                for (path, expected_tail) in [
                    (&paths.stdout, b"last stdout".as_slice()),
                    (&paths.stderr, b"last warning".as_slice()),
                ] {
                    let mut artifact = fs::File::open(path).unwrap();
                    assert_eq!(
                        artifact.metadata().unwrap().len(),
                        8388608 + expected_tail.len() as u64
                    );
                    artifact
                        .seek(SeekFrom::End(-(expected_tail.len() as i64)))
                        .unwrap();
                    let mut tail = [0; 12];
                    artifact
                        .read_exact(&mut tail[..expected_tail.len()])
                        .unwrap();
                    assert_eq!(&tail[..expected_tail.len()], expected_tail);
                }
                Ok(vec![Finding::new(FindingSeverity::Warning, "last warning")])
            },
        )
        .unwrap();
    report.complete().unwrap();
    assert!(result.stdout.is_empty());
    assert!(result.stderr.is_empty());
    assert_eq!(report.report().summary.warnings, 1);
    assert_eq!(
        report.report().checks[0].findings[0].message,
        "last warning"
    );
}

#[test]
fn parallel_worker_output_is_saved_before_the_worker_finishes() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();
    let directory = report.report_dir().to_path_buf();
    let token = CancellationToken::new();
    let child_token = token.clone();
    let worker = std::thread::spawn(move || {
        let commands = [CommandSpec::new("clamav", "/not-run")];
        let workers = [shell_task("clamav-worker-001", "printf partial; sleep 30")];
        report
            .execute_sequence_with_parallel(
                &Runner::default(),
                &commands,
                &child_token,
                Some(ParallelExecution {
                    check_name: "clamav",
                    commands: &workers,
                    max_parallel: 1,
                    preflight: None,
                    lifecycle: None,
                    aggregate: aggregate_first_as_clamav,
                }),
                |_| vec![],
            )
            .unwrap();
    });
    let artifact = directory.join("check-000-worker-000-stdout.bin");
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut observed = false;
    while std::time::Instant::now() < deadline {
        if fs::read(&artifact).ok().as_deref() == Some(b"partial") {
            observed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    token.cancel();
    worker.join().unwrap();
    assert!(observed, "worker output should be persisted while running");
    assert_eq!(fs::read(artifact).unwrap(), b"partial");
}

#[test]
fn individually_executed_installation_saves_output_before_exit() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["install"]).unwrap();
    let artifact = report.report_dir().join("check-000-stdout.bin");
    let token = CancellationToken::new();
    let child_token = token.clone();
    let worker = std::thread::spawn(move || {
        report
            .execute_recorded(
                &Runner::default(),
                &shell_task("install", "printf progress; sleep 30"),
                &child_token,
                |_| vec![],
            )
            .unwrap();
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut observed = false;
    while std::time::Instant::now() < deadline {
        if fs::read(&artifact).ok().as_deref() == Some(b"progress") {
            observed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    token.cancel();
    worker.join().unwrap();
    assert!(observed);
}

#[test]
fn parallel_preflight_output_is_saved_before_exit() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();
    let artifact = report.report_dir().join("check-000-worker-000-stdout.bin");
    let token = CancellationToken::new();
    let child_token = token.clone();
    let handle = std::thread::spawn(move || {
        let commands = [CommandSpec::new("clamav", "/not-run")];
        let workers = [shell_task("clamav-worker-001", "exit 0")];
        report
            .execute_sequence_with_parallel(
                &Runner::default(),
                &commands,
                &child_token,
                Some(ParallelExecution {
                    check_name: "clamav",
                    commands: &workers,
                    max_parallel: 1,
                    preflight: Some(shell_task(
                        "clamav-privilege-check",
                        "printf ready; sleep 30",
                    )),
                    lifecycle: None,
                    aggregate: aggregate_first_as_clamav,
                }),
                |_| vec![],
            )
            .unwrap();
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut observed = false;
    while std::time::Instant::now() < deadline {
        if fs::read(&artifact).ok().as_deref() == Some(b"ready") {
            observed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    token.cancel();
    handle.join().unwrap();
    assert!(observed, "preflight output must be available while running");
}

#[test]
fn private_daemon_output_is_saved_while_waiting_for_readiness() {
    let temp = TestDir::new();
    let native = temp.path().join("native.conf");
    fs::write(&native, "").unwrap();
    let daemon = temp.path().join("fake-clamd");
    fs::write(&daemon, "#!/bin/sh\nprintf starting; exec sleep 30\n").unwrap();
    fs::set_permissions(&daemon, fs::Permissions::from_mode(0o700)).unwrap();
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();
    let artifact = report.report_dir().join("check-000-worker-001-stdout.bin");
    let token = CancellationToken::new();
    let child_token = token.clone();
    let temp_base = temp.path().to_path_buf();
    let handle = std::thread::spawn(move || {
        let commands = [CommandSpec::new("clamav", "/not-run")];
        let workers = [shell_task("clamav-worker-001", "exit 0")];
        let lifecycle = DaemonLifecycle {
            inspect: shell_task("clamav-daemon-state", "printf inactive"),
            is_active: |_| Some(false),
            private: Some(simplesecurity::private_clamd::PrivateClamdSpec {
                program: daemon,
                native_config: native,
                temp_base,
                timeout: Duration::from_secs(30),
            }),
        };
        report
            .execute_sequence_with_parallel(
                &Runner::default(),
                &commands,
                &child_token,
                Some(ParallelExecution {
                    check_name: "clamav",
                    commands: &workers,
                    max_parallel: 1,
                    preflight: None,
                    lifecycle: Some(lifecycle),
                    aggregate: aggregate_first_as_clamav,
                }),
                |_| vec![],
            )
            .unwrap();
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut observed = false;
    while std::time::Instant::now() < deadline {
        if fs::read(&artifact).ok().as_deref() == Some(b"starting") {
            observed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    token.cancel();
    handle.join().unwrap();
    assert!(observed, "daemon output must be saved while starting");
}

#[test]
fn summary_distinguishes_threats_warnings_errors_and_completed_checks() {
    let temp = TestDir::new();
    let mut report = store(&temp)
        .create("default", vec![], ["clamav", "rkhunter", "lynis", "ss"])
        .unwrap();
    for name in ["clamav", "rkhunter", "lynis", "ss"] {
        report.start_check(name, Some(1234)).unwrap();
    }
    report
        .record_result(
            &task_result("clamav", TaskStatus::Completed, b"", b""),
            vec![Finding::new(FindingSeverity::Threat, "signature match")],
        )
        .unwrap();
    report
        .record_result(
            &task_result("rkhunter", TaskStatus::Completed, b"", b""),
            vec![Finding::new(FindingSeverity::Warning, "review this result")],
        )
        .unwrap();
    report
        .record_result(
            &task_result("lynis", TaskStatus::Failed, b"partial", b"exit 1"),
            vec![Finding::new(
                FindingSeverity::Error,
                "command returned an error",
            )],
        )
        .unwrap();
    report
        .record_result(&task_result("ss", TaskStatus::Completed, b"", b""), vec![])
        .unwrap();

    let summary = &report.report().summary;
    assert_eq!(summary.threats, 1);
    assert_eq!(summary.warnings, 1);
    assert_eq!(summary.errors, 1);
    assert_eq!(summary.completed, 3);
    assert_eq!(report.report().exit_code(), 4);
}

#[test]
fn clamav_detection_exit_code_is_a_completed_threat_not_an_execution_error() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();
    let mut detected = task_result(
        "clamav",
        TaskStatus::Failed,
        b"/tmp/eicar: Test.Signature FOUND\n",
        b"",
    );
    detected.exit_code = Some(1);

    report
        .record_result(
            &detected,
            vec![Finding::new(FindingSeverity::Threat, "Test.Signature")],
        )
        .unwrap();
    report.complete().unwrap();

    assert_eq!(report.report().checks[0].status, CheckStatus::Completed);
    assert_eq!(report.report().summary.threats, 1);
    assert_eq!(report.report().summary.errors, 0);
    assert_eq!(report.report().exit_code(), 3);
}

#[test]
fn parallel_subprocess_outputs_and_telemetry_are_saved_in_one_tool_check() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();
    report.start_check("clamav", None).unwrap();
    let worker = task_result(
        "clamav-worker-001",
        TaskStatus::Completed,
        b"/tmp/clean: OK\n",
        b"worker stderr",
    );
    let aggregate = TaskResult {
        name: "clamav".into(),
        status: TaskStatus::Completed,
        pid: worker.pid,
        exit_code: Some(0),
        duration: worker.duration,
        stdout: b"worker summary\n".to_vec(),
        stderr: Vec::new(),
        error: None,
    };

    report
        .record_parallel_result(&aggregate, &[worker], Vec::new())
        .unwrap();
    report.complete().unwrap();

    let check = &report.report().checks[0];
    assert_eq!(check.status, CheckStatus::Completed);
    assert_eq!(check.processes.len(), 1);
    assert_eq!(check.processes[0].name, "clamav-worker-001");
    assert_eq!(check.processes[0].status, "Completed");
    assert_eq!(
        fs::read(report.report_dir().join(&check.processes[0].stdout_file)).unwrap(),
        b"/tmp/clean: OK\n"
    );
    assert_eq!(
        fs::read(report.report_dir().join(&check.processes[0].stderr_file)).unwrap(),
        b"worker stderr"
    );
}

#[test]
fn private_daemon_artifacts_are_available_when_rendering_report() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store.create("default", vec![], ["clamav"]).unwrap();
    let aggregate = task_result("clamav", TaskStatus::Completed, b"scanner output", b"");
    let daemon = task_result(
        "clamav-private-daemon",
        TaskStatus::Completed,
        b"daemon log",
        b"daemon stderr",
    );
    report
        .record_parallel_result(&aggregate, &[daemon], Vec::new())
        .unwrap();
    report.complete().unwrap();
    let rendered = store.render_latest().unwrap().unwrap();
    assert!(rendered.contains("daemon log"));
    assert!(rendered.contains("daemon stderr"));
}

#[test]
fn failed_parallel_privilege_preflight_does_not_start_scan_workers() {
    let temp = TestDir::new();
    let sentinel = temp.path().join("scanner-started");
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();
    let logical_commands = [CommandSpec::new("clamav", "/not-run")];
    let workers = [shell_task(
        "clamav-worker-001",
        &format!("touch {}", sentinel.display()),
    )];
    let preflight = shell_task("clamav-privilege-check", "exit 1");

    report
        .execute_sequence_with_parallel(
            &Runner::default(),
            &logical_commands,
            &CancellationToken::new(),
            Some(ParallelExecution {
                check_name: "clamav",
                commands: &workers,
                max_parallel: 1,
                preflight: Some(preflight),
                lifecycle: None,
                aggregate: aggregate_first_as_clamav,
            }),
            |_| vec![],
        )
        .unwrap();

    assert!(!sentinel.exists());
    assert_eq!(report.report().checks[0].status, CheckStatus::Error);
    assert_eq!(report.report().checks[0].processes.len(), 1);
    assert_eq!(
        report.report().checks[0].processes[0].name,
        "clamav-privilege-check"
    );
}

#[test]
fn parallel_check_reports_elapsed_time_without_counting_overlapping_processes_twice() {
    let temp = TestDir::new();
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();
    let commands = [CommandSpec::new("clamav", "/not-run")];
    let workers = [shell_task("clamav-worker-001", "printf scanned")];
    fn aggregate_with_overlapping_durations(results: &[TaskResult]) -> TaskResult {
        let mut aggregate = aggregate_first_as_clamav(results);
        aggregate.duration = Duration::from_secs(3600);
        aggregate
    }
    report
        .execute_sequence_with_parallel(
            &Runner::default(),
            &commands,
            &CancellationToken::new(),
            Some(ParallelExecution {
                check_name: "clamav",
                commands: &workers,
                max_parallel: 1,
                preflight: None,
                lifecycle: None,
                aggregate: aggregate_with_overlapping_durations,
            }),
            |_| vec![],
        )
        .unwrap();
    assert!(report.report().checks[0].duration_ms.unwrap() < 5_000);
}

#[test]
fn clamav_reuses_an_active_daemon_without_stopping_it() {
    let temp = TestDir::new();
    let lifecycle = DaemonLifecycle {
        inspect: shell_task("clamav-daemon-state", "printf 'active\\n'"),
        is_active: test_daemon_active,
        private: Some(simplesecurity::private_clamd::PrivateClamdSpec {
            program: "/must-not-start".into(),
            native_config: "/must-not-read".into(),
            temp_base: temp.path().to_path_buf(),
            timeout: Duration::from_secs(1),
        }),
    };
    let workers = [shell_task("clamav-worker-001", "printf scanned")];
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();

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
                aggregate: aggregate_all_as_clamav,
            }),
            |_| vec![],
        )
        .unwrap();

    assert_eq!(report.report().checks[0].status, CheckStatus::Completed);
    assert_eq!(
        report.report().checks[0]
            .processes
            .iter()
            .map(|process| process.name.as_str())
            .collect::<Vec<_>>(),
        ["clamav-daemon-state", "clamav-worker-001"]
    );
}

#[test]
fn clamav_does_not_start_or_stop_a_shared_inactive_service() {
    let temp = TestDir::new();
    let worker_marker = temp.path().join("worker-started");
    let lifecycle = DaemonLifecycle {
        inspect: shell_task("clamav-daemon-state", "printf 'inactive\\n'"),
        is_active: test_daemon_active,
        private: None,
    };
    let workers = [shell_task(
        "clamav-worker-001",
        &format!("touch {}", worker_marker.display()),
    )];
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();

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
                aggregate: aggregate_all_as_clamav,
            }),
            |_| vec![],
        )
        .unwrap();

    assert!(!worker_marker.exists());
    assert_eq!(report.report().checks[0].status, CheckStatus::Error);
    assert!(
        report.report().checks[0].processes[0]
            .error
            .as_deref()
            .unwrap()
            .contains("no private daemon is available")
    );
    assert_eq!(
        report.report().checks[0]
            .processes
            .iter()
            .map(|process| process.name.as_str())
            .collect::<Vec<_>>(),
        ["clamav-daemon-state"]
    );
}

#[test]
fn clamav_tries_an_existing_daemon_when_service_state_is_unavailable() {
    let temp = TestDir::new();
    let worker_marker = temp.path().join("scan-attempted");
    let lifecycle = DaemonLifecycle {
        inspect: shell_task("clamav-daemon-state", "exit 1"),
        is_active: test_daemon_active,
        private: None,
    };
    let workers = [shell_task(
        "clamav-worker-001",
        &format!("touch {}", worker_marker.display()),
    )];
    let mut report = store(&temp).create("default", vec![], ["clamav"]).unwrap();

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
                aggregate: aggregate_all_as_clamav,
            }),
            |_| vec![],
        )
        .unwrap();

    assert!(worker_marker.exists());
    assert_eq!(report.report().checks[0].status, CheckStatus::Error);
    assert_eq!(report.report().checks[0].processes.len(), 2);
    assert_eq!(
        report.report().checks[0].processes[0].name,
        "clamav-daemon-state"
    );
    assert_eq!(
        report.report().checks[0].processes[1].name,
        "clamav-worker-001"
    );
}

#[test]
fn exit_code_prioritizes_interruption_then_errors_then_findings() {
    let temp = TestDir::new();
    let store = store(&temp);

    let mut interrupted = store.create("default", vec![], ["clamav"]).unwrap();
    interrupted.interrupt().unwrap();
    assert_eq!(interrupted.report().exit_code(), 130);

    let mut failed = store.create("default", vec![], ["lynis"]).unwrap();
    failed.start_check("lynis", Some(1)).unwrap();
    failed
        .record_result(
            &task_result("lynis", TaskStatus::Error, b"", b"missing executable"),
            vec![],
        )
        .unwrap();
    failed.complete().unwrap();
    assert_eq!(failed.report().exit_code(), 2);

    let mut finding = store.create("default", vec![], ["clamav"]).unwrap();
    finding.start_check("clamav", Some(2)).unwrap();
    finding
        .record_result(
            &task_result("clamav", TaskStatus::Completed, b"", b""),
            vec![Finding::new(FindingSeverity::Threat, "detected")],
        )
        .unwrap();
    finding.complete().unwrap();
    assert_eq!(finding.report().exit_code(), 3);

    let mut clean = store.create("default", vec![], ["ss"]).unwrap();
    clean.start_check("ss", Some(3)).unwrap();
    clean
        .record_result(&task_result("ss", TaskStatus::Completed, b"", b""), vec![])
        .unwrap();
    clean.complete().unwrap();
    assert_eq!(clean.report().exit_code(), 0);

    let mut incomplete = store.create("default", vec![], ["clamav", "ss"]).unwrap();
    incomplete.start_check("clamav", Some(4)).unwrap();
    incomplete
        .record_result(
            &task_result("clamav", TaskStatus::Completed, b"", b""),
            vec![Finding::new(FindingSeverity::Threat, "detected")],
        )
        .unwrap();
    incomplete.skip_check("ss", "not available").unwrap();
    incomplete.complete().unwrap();
    assert_eq!(incomplete.report().exit_code(), 4);

    let mut skipped = store.create("default", vec![], ["ss"]).unwrap();
    skipped.skip_check("ss", "permission was declined").unwrap();
    skipped.complete().unwrap();
    assert_eq!(skipped.report().exit_code(), 2);

    let mut term = store.create("default", vec![], ["ss"]).unwrap();
    term.interrupt_with_signal(libc::SIGTERM).unwrap();
    assert_eq!(term.report().exit_code(), 143);
}

#[test]
fn interrupted_report_marks_running_and_pending_checks_and_survives_reload() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store
        .create("network", vec![], ["ss", "systemctl", "journalctl"])
        .unwrap();
    report.start_check("ss", Some(11)).unwrap();
    report.start_check("systemctl", Some(12)).unwrap();
    report
        .record_result(
            &task_result("ss", TaskStatus::Completed, b"listening", b""),
            vec![],
        )
        .unwrap();
    report.interrupt().unwrap();

    let loaded = store.latest().unwrap().unwrap();
    assert_eq!(loaded.status, AuditStatus::Interrupted);
    assert_eq!(loaded.checks[0].status, CheckStatus::Completed);
    assert_eq!(loaded.checks[1].status, CheckStatus::Interrupted);
    assert_eq!(loaded.checks[2].status, CheckStatus::Interrupted);
    assert_eq!(loaded.summary.completed, 1);
    assert_eq!(loaded.summary.interrupted, 2);
    assert_eq!(loaded.exit_code(), 130);
}

#[test]
fn refuses_to_mark_a_report_complete_while_checks_are_pending() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store.create("default", vec![], ["clamav"]).unwrap();

    assert!(report.complete().unwrap_err().contains("pending"));
    assert_eq!(
        store.latest().unwrap().unwrap().status,
        AuditStatus::Running
    );
}

#[test]
fn reads_latest_report_and_renders_output_without_terminal_control_sequences() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut first = store.create("default", vec![], ["ss"]).unwrap();
    first.start_check("ss", Some(1)).unwrap();
    first
        .record_result(
            &task_result("ss", TaskStatus::Completed, b"old", b""),
            vec![],
        )
        .unwrap();
    first.complete().unwrap();
    std::thread::sleep(Duration::from_millis(5));

    let mut latest = store
        .create("network", vec!["/proc".into()], ["ss"])
        .unwrap();
    latest.start_check("ss", Some(2)).unwrap();
    latest
        .record_result(
            &task_result("ss", TaskStatus::Completed, b"new\x1b[31mred\x1b[0m", b""),
            vec![Finding::new(FindingSeverity::Warning, "check manually")],
        )
        .unwrap();
    latest.complete().unwrap();

    assert_eq!(store.latest().unwrap().unwrap().id, latest.report().id);
    let rendered = store.render_latest().unwrap().unwrap();
    assert!(rendered.contains("Profile: network"));
    assert!(rendered.contains("threats=0, warnings=1, errors=0, completed=1"));
    assert!(rendered.contains("new\\x1b[31mred\\x1b[0m"));
}

#[test]
fn errors_when_the_latest_manifest_is_corrupted() {
    let temp = TestDir::new();
    let store = store(&temp);
    let report = store.create("default", vec![], ["ss"]).unwrap();
    fs::write(report.report_path(), b"not json").unwrap();

    assert!(store.latest().unwrap_err().contains("cannot parse report"));
}

#[test]
fn rejects_report_artifact_paths_that_escape_the_report_directory() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store.create("default", vec![], ["ss"]).unwrap();
    report.start_check("ss", Some(7)).unwrap();
    report
        .record_result(
            &task_result("ss", TaskStatus::Completed, b"safe", b""),
            vec![],
        )
        .unwrap();
    report.complete().unwrap();

    let manifest = report.report_path();
    let contents = fs::read_to_string(&manifest).unwrap();
    let artifact = report.report().checks[0].stdout_file.as_ref().unwrap();
    fs::write(manifest, contents.replace(artifact, "../outside")).unwrap();
    assert!(
        store
            .render_latest()
            .unwrap_err()
            .contains("invalid artifact path")
    );
}

#[test]
fn reports_without_threats_do_not_promote_generic_warnings_to_threats() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store.create("default", vec![], ["rkhunter"]).unwrap();
    report.start_check("rkhunter", Some(9)).unwrap();
    report
        .record_result(
            &task_result("rkhunter", TaskStatus::Completed, b"", b""),
            vec![Finding::new(
                FindingSeverity::Warning,
                "review recommendation",
            )],
        )
        .unwrap();
    report.complete().unwrap();

    assert_eq!(report.report().summary.warnings, 1);
    assert_eq!(report.report().summary.threats, 0);
    assert_eq!(report.report().exit_code(), 1);
}

#[test]
fn executes_checks_sequentially_and_persists_each_failure_and_output() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store
        .create("default", vec![], ["first", "failed", "last"])
        .unwrap();
    let commands = [
        shell_task("first", "printf first"),
        shell_task("failed", "printf partial; printf problem >&2; exit 7"),
        shell_task("last", "printf last"),
    ];

    let results = report
        .execute_sequence(
            &Runner::default(),
            &commands,
            &CancellationToken::new(),
            |_| vec![],
        )
        .unwrap();

    assert_eq!(results.len(), 3);
    assert_eq!(results[0].status, TaskStatus::Completed);
    assert_eq!(results[1].status, TaskStatus::Failed);
    assert_eq!(results[2].status, TaskStatus::Completed);
    assert_eq!(report.report().status, AuditStatus::Completed);
    assert_eq!(report.report().summary.completed, 2);
    assert_eq!(report.report().summary.errors, 1);
    let persisted = store.latest().unwrap().unwrap();
    assert_eq!(persisted.checks[1].status, CheckStatus::Failed);
    assert_eq!(
        fs::read(
            report
                .report_dir()
                .join(persisted.checks[1].stdout_file.as_ref().unwrap())
        )
        .unwrap(),
        b"partial"
    );
    assert_eq!(
        fs::read(
            report
                .report_dir()
                .join(persisted.checks[1].stderr_file.as_ref().unwrap())
        )
        .unwrap(),
        b"problem"
    );
}

#[test]
fn executes_pending_checks_after_an_optional_install_check_is_skipped() {
    let temp = TestDir::new();
    let store = store(&temp);
    let mut report = store.create("network", vec![], ["install", "ufw"]).unwrap();
    report
        .skip_check("install", "package already installed")
        .unwrap();

    let results = report
        .execute_sequence(
            &Runner::default(),
            &[shell_task("ufw", "printf 'Status: active\\n'")],
            &CancellationToken::new(),
            |_| vec![],
        )
        .unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].status, TaskStatus::Completed);
    assert_eq!(report.report().checks[0].status, CheckStatus::Skipped);
    assert_eq!(report.report().checks[1].status, CheckStatus::Completed);
    assert_eq!(report.report().status, AuditStatus::Completed);
}

#[test]
fn execution_cancellation_saves_the_current_and_pending_checks_as_interrupted() {
    let temp = TestDir::new();
    let store = store(&temp);
    let report = store
        .create("default", vec![], ["long", "pending"])
        .unwrap();
    let cancellation = CancellationToken::new();
    let worker_cancellation = cancellation.clone();
    let worker = std::thread::spawn(move || {
        let mut report = report;
        let commands = [
            shell_task("long", "sleep 30"),
            shell_task("pending", "printf should-not-run"),
        ];
        let results = report.execute_sequence(
            &Runner::default(),
            &commands,
            &worker_cancellation,
            |_| vec![],
        );
        (report, results)
    });
    std::thread::sleep(Duration::from_millis(100));
    cancellation.cancel();
    let (report, results) = worker.join().unwrap();
    let results = results.unwrap();

    assert_eq!(results.len(), 2);
    assert!(
        results
            .iter()
            .all(|result| result.status == TaskStatus::Interrupted)
    );
    assert_eq!(report.report().status, AuditStatus::Interrupted);
    assert_eq!(report.report().summary.interrupted, 2);
    let persisted = store.latest().unwrap().unwrap();
    assert_eq!(persisted.status, AuditStatus::Interrupted);
    assert_eq!(persisted.checks[0].status, CheckStatus::Interrupted);
    assert_eq!(persisted.checks[1].status, CheckStatus::Interrupted);
}

fn shell_task(name: &str, script: &str) -> CommandSpec {
    CommandSpec::new(name, "/bin/sh").args(["-c", script])
}

fn test_daemon_active(result: &TaskResult) -> Option<bool> {
    if result.status != TaskStatus::Completed || result.exit_code != Some(0) {
        return None;
    }
    match String::from_utf8_lossy(&result.stdout).trim() {
        "active" => Some(true),
        "inactive" => Some(false),
        _ => None,
    }
}

fn aggregate_all_as_clamav(results: &[TaskResult]) -> TaskResult {
    let status = if results
        .iter()
        .all(|result| result.status == TaskStatus::Completed)
    {
        TaskStatus::Completed
    } else {
        TaskStatus::Error
    };
    TaskResult {
        name: "clamav".into(),
        status,
        exit_code: Some(if status == TaskStatus::Completed {
            0
        } else {
            2
        }),
        duration: results.iter().map(|result| result.duration).sum(),
        stdout: Vec::new(),
        stderr: Vec::new(),
        pid: None,
        error: None,
    }
}

fn aggregate_first_as_clamav(results: &[TaskResult]) -> TaskResult {
    let first = results
        .first()
        .expect("parallel test has a preflight result");
    let status = if first.status == TaskStatus::Completed && first.exit_code == Some(0) {
        first.status
    } else {
        TaskStatus::Error
    };
    TaskResult {
        name: "clamav".into(),
        status,
        exit_code: if status == TaskStatus::Completed {
            first.exit_code
        } else {
            Some(2)
        },
        ..first.clone()
    }
}
