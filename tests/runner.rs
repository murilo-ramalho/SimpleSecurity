use simplesecurity::runner::{
    CancellationToken, CommandSpec, Privilege, ProcessEvent, Runner, TaskStatus,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
    thread,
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
            "simplesecurity-runner-{}-{nonce}",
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

fn shell(name: &str, script: &str) -> CommandSpec {
    CommandSpec::new(name, "/bin/sh").args(["-c", script])
}

#[test]
fn captures_stdout_stderr_and_success_exit_code() {
    let result = Runner::default().run_one(
        &shell("output", "printf out; printf err >&2"),
        &CancellationToken::new(),
    );
    assert_eq!(result.status, TaskStatus::Completed);
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout, b"out");
    assert_eq!(result.stderr, b"err");
    assert!(result.duration < Duration::from_secs(2));
    assert!(result.pid.is_some());
}

#[test]
fn captures_large_stdout_and_stderr_without_pipe_deadlock() {
    let script =
        "i=0; while [ $i -lt 50000 ]; do printf 'abcd'; printf 'wxyz' >&2; i=$((i + 1)); done";
    let result =
        Runner::default().run_one(&shell("large-output", script), &CancellationToken::new());
    assert_eq!(result.status, TaskStatus::Completed);
    assert_eq!(result.stdout.len(), 200_000);
    assert_eq!(result.stderr.len(), 200_000);
}

#[test]
fn artifact_write_failure_is_reported_without_blocking_other_stream() {
    let temp = TestDir::new();
    let stdout = temp.path().join("readonly");
    let stderr = temp.path().join("stderr");
    fs::write(&stdout, b"").unwrap();
    let readonly = fs::File::open(&stdout).unwrap();
    let writable = fs::File::create(&stderr).unwrap();
    let task = shell(
        "write-failure",
        "i=0; while [ $i -lt 50000 ]; do printf x; printf y >&2; i=$((i + 1)); done",
    );
    let result = Runner::default().run_one_with_output(
        &task,
        &CancellationToken::new(),
        &mut |_| {},
        Some((readonly, writable)),
    );
    assert_eq!(result.status, TaskStatus::Error);
    assert!(result.error.unwrap().contains("cannot capture stdout"));
    assert_eq!(fs::metadata(stderr).unwrap().len(), 50_000);
}

#[test]
fn returns_nonzero_exit_as_failure_and_continues_sequence() {
    let tasks = [
        shell("first", "printf first; exit 7"),
        shell("second", "printf second"),
    ];
    let results = Runner::default().run_sequence(&tasks, &CancellationToken::new());
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].status, TaskStatus::Failed);
    assert_eq!(results[0].exit_code, Some(7));
    assert_eq!(results[1].status, TaskStatus::Completed);
    assert_eq!(results[1].stdout, b"second");
}

#[test]
fn reports_spawn_error_without_panicking() {
    let task = CommandSpec::new("missing", "/not/a/real/executable");
    let result = Runner::default().run_one(&task, &CancellationToken::new());
    assert_eq!(result.status, TaskStatus::Error);
    assert!(result.error.unwrap().contains("not/a/real/executable"));
    assert!(result.pid.is_none());
}

#[test]
fn enforces_timeout_and_terminates_process_group() {
    let task = shell("timeout", "sleep 30").timeout(Duration::from_millis(100));
    let result = Runner::default().run_one(&task, &CancellationToken::new());
    assert_eq!(result.status, TaskStatus::TimedOut);
    assert!(result.duration < Duration::from_secs(3));
}

#[test]
fn cancellation_terminates_running_process_and_marks_pending_tasks() {
    let token = CancellationToken::new();
    let runner = Arc::new(Runner::default());
    let worker_token = token.clone();
    let worker_runner = Arc::clone(&runner);
    let worker = thread::spawn(move || {
        let tasks = [
            shell("long", "sleep 30"),
            shell("pending", "printf should-not-run"),
        ];
        worker_runner.run_sequence(&tasks, &worker_token)
    });
    thread::sleep(Duration::from_millis(100));
    token.cancel();
    let results = worker.join().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].status, TaskStatus::Interrupted);
    assert_eq!(results[1].status, TaskStatus::Interrupted);
    assert!(results[0].duration < Duration::from_secs(3));
}

#[test]
fn elevated_task_uses_only_the_configured_privilege_wrapper() {
    let temp = TestDir::new();
    let fake_sudo = temp.path().join("sudo-test-double");
    fs::write(
        &fake_sudo,
        "#!/bin/sh\n[ \"$1\" = \"--\" ] || exit 90\nshift\nexec \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake_sudo, fs::Permissions::from_mode(0o700)).unwrap();
    let runner = Runner::new(fake_sudo);
    let task = shell("elevated", "printf elevated").privileged(Privilege::Required);
    let result = runner.run_one(&task, &CancellationToken::new());
    assert_eq!(result.status, TaskStatus::Completed);
    assert_eq!(result.stdout, b"elevated");
}

#[test]
fn noninteractive_elevated_task_uses_sudo_noninteractive_flag() {
    let temp = TestDir::new();
    let fake_sudo = temp.path().join("sudo-test-double");
    fs::write(
        &fake_sudo,
        "#!/bin/sh\n[ \"$1\" = \"-n\" ] || exit 90\nshift\n[ \"$1\" = \"--\" ] || exit 91\nshift\nexec \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake_sudo, fs::Permissions::from_mode(0o700)).unwrap();
    let runner = Runner::new(fake_sudo);
    let task = shell("elevated-noninteractive", "printf noninteractive")
        .privileged(Privilege::RequiredNonInteractive);

    let result = runner.run_one(&task, &CancellationToken::new());

    assert_eq!(result.status, TaskStatus::Completed);
    assert_eq!(result.stdout, b"noninteractive");
}

#[test]
fn already_cancelled_task_does_not_spawn() {
    let token = CancellationToken::new();
    token.cancel();
    let result = Runner::default().run_one(&shell("cancelled", "exit 0"), &token);
    assert_eq!(result.status, TaskStatus::Interrupted);
    assert!(result.pid.is_none());
}

#[test]
fn cancellation_token_keeps_sigterm_cause_for_report_exit_code() {
    let token = CancellationToken::new();
    token.cancel_with_signal(libc::SIGTERM);

    assert!(token.is_cancelled());
    assert_eq!(token.signal(), Some(libc::SIGTERM));
}

#[test]
fn zero_timeout_is_rejected_before_spawn() {
    let task = shell("invalid-timeout", "exit 0").timeout(Duration::ZERO);
    let result = Runner::default().run_one(&task, &CancellationToken::new());
    assert_eq!(result.status, TaskStatus::Error);
    assert!(
        result
            .error
            .unwrap()
            .contains("timeout must be greater than zero")
    );
}

#[test]
fn runner_does_not_interpret_process_output_as_shell_input() {
    let temp = TestDir::new();
    let sentinel = temp.path().join("created-by-shell");
    let input = format!("$(touch {})", sentinel.display());
    let task = CommandSpec::new("literal-arg", "/bin/printf").args(["%s", input.as_str()]);
    let result = Runner::default().run_one(&task, &CancellationToken::new());
    assert_eq!(result.status, TaskStatus::Completed);
    assert_eq!(result.stdout, input.as_bytes());
    assert!(!sentinel.exists());
}

#[test]
fn command_arguments_are_passed_as_distinct_argv_entries() {
    let task = CommandSpec::new("argv", "/bin/printf").args(["%s|%s", "one two", "three"]);
    let result = Runner::default().run_one(&task, &CancellationToken::new());
    assert_eq!(result.stdout, b"one two|three");
}

#[test]
fn bounded_parallel_runner_never_exceeds_the_requested_process_limit() {
    let temp = TestDir::new();
    let lock_dir = temp.path();
    let script = r#"
lock="$1/lock"
while ! mkdir "$lock" 2>/dev/null; do sleep 0.005; done
active=$(cat "$1/active" 2>/dev/null || printf 0)
active=$((active + 1))
printf '%s' "$active" > "$1/active"
maximum=$(cat "$1/maximum" 2>/dev/null || printf 0)
if [ "$active" -gt "$maximum" ]; then printf '%s' "$active" > "$1/maximum"; fi
rmdir "$lock"
sleep 0.08
while ! mkdir "$lock" 2>/dev/null; do sleep 0.005; done
active=$(cat "$1/active")
printf '%s' "$((active - 1))" > "$1/active"
rmdir "$lock"
printf '%s' "$2"
"#;
    let tasks = (0..8)
        .map(|index| {
            let index_arg = index.to_string();
            CommandSpec::new(format!("worker-{index}"), "/bin/sh").args([
                "-c",
                script,
                "runner-test",
                lock_dir.to_str().unwrap(),
                index_arg.as_str(),
            ])
        })
        .collect::<Vec<_>>();

    let results = Runner::default().run_bounded_parallel(&tasks, 3, &CancellationToken::new());

    assert_eq!(results.len(), tasks.len());
    assert!(
        results
            .iter()
            .all(|result| result.status == TaskStatus::Completed)
    );
    assert_eq!(fs::read_to_string(lock_dir.join("maximum")).unwrap(), "3");
    assert_eq!(fs::read_to_string(lock_dir.join("active")).unwrap(), "0");
}

#[test]
fn interactive_task_is_still_tracked_and_captures_streamed_output() {
    let runner = Runner::new("/usr/bin/sudo");
    let task = shell(
        "interactive",
        "printf 'visible output\\n'; printf 'visible error\\n' >&2",
    )
    .interactive_io();
    let result = runner.run_one(&task, &CancellationToken::new());

    assert_eq!(result.status, TaskStatus::Completed);
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout, b"visible output\n");
    assert_eq!(result.stderr, b"visible error\n");
}

#[test]
fn observer_receives_start_and_finish_events_in_execution_order() {
    let tasks = [shell("one", "sleep 0.05"), shell("two", "exit 0")];
    let mut events = Vec::new();
    let results = Runner::default().run_sequence_with(&tasks, &CancellationToken::new(), |event| {
        events.push(event.clone())
    });
    assert_eq!(results.len(), 2);
    assert_eq!(events.len(), 4);
    assert!(
        matches!(&events[0], ProcessEvent::Started { task_name, pid, .. } if task_name == "one" && *pid > 0)
    );
    assert!(
        matches!(&events[1], ProcessEvent::Finished { task_name, status: TaskStatus::Completed, duration } if task_name == "one" && *duration >= Duration::from_millis(40))
    );
    assert!(matches!(&events[2], ProcessEvent::Started { task_name, .. } if task_name == "two"));
    assert!(
        matches!(&events[3], ProcessEvent::Finished { task_name, status: TaskStatus::Completed, .. } if task_name == "two")
    );
}
