use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Privilege {
    None,
    Required,
    RequiredNonInteractive,
}

#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub name: String,
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub timeout: Option<Duration>,
    pub privilege: Privilege,
    pub interactive_io: bool,
}

impl CommandSpec {
    pub fn new(name: impl Into<String>, program: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            program: program.into(),
            args: Vec::new(),
            timeout: None,
            privilege: Privilege::None,
            interactive_io: false,
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_owned()));
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn privileged(mut self, privilege: Privilege) -> Self {
        self.privilege = privilege;
        self
    }

    pub fn interactive_io(mut self) -> Self {
        self.interactive_io = true;
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskStatus {
    Completed,
    Failed,
    Error,
    TimedOut,
    Interrupted,
}

#[derive(Clone, Debug)]
pub struct TaskResult {
    pub name: String,
    pub status: TaskStatus,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub duration: Duration,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub enum ProcessEvent {
    Started {
        task_name: String,
        pid: u32,
        started_at: Instant,
    },
    Finished {
        task_name: String,
        status: TaskStatus,
        duration: Duration,
    },
}

impl TaskResult {
    fn not_started(name: &str, status: TaskStatus, message: &str) -> Self {
        Self {
            name: name.to_owned(),
            status,
            pid: None,
            exit_code: None,
            duration: Duration::ZERO,
            stdout: Vec::new(),
            stderr: Vec::new(),
            error: Some(message.to_owned()),
        }
    }
}

#[derive(Debug, Default)]
struct CancellationState {
    manual: AtomicBool,
    sigint: Arc<AtomicBool>,
    sigterm: Arc<AtomicBool>,
}

#[derive(Clone, Debug, Default)]
pub struct CancellationToken(Arc<CancellationState>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.manual.store(true, Ordering::SeqCst);
    }

    pub fn cancel_with_signal(&self, signal: i32) {
        match signal {
            signal_hook::consts::SIGINT => self.0.sigint.store(true, Ordering::SeqCst),
            signal_hook::consts::SIGTERM => self.0.sigterm.store(true, Ordering::SeqCst),
            _ => self.cancel(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.manual.load(Ordering::SeqCst)
            || self.0.sigint.load(Ordering::SeqCst)
            || self.0.sigterm.load(Ordering::SeqCst)
    }

    pub fn signal(&self) -> Option<i32> {
        if self.0.sigterm.load(Ordering::SeqCst) {
            Some(signal_hook::consts::SIGTERM)
        } else if self.0.sigint.load(Ordering::SeqCst) {
            Some(signal_hook::consts::SIGINT)
        } else {
            None
        }
    }

    pub fn from_process_signals() -> io::Result<Self> {
        let token = Self::new();
        signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&token.0.sigint))?;
        signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&token.0.sigterm))?;
        Ok(token)
    }
}

#[derive(Clone, Debug)]
pub struct Runner {
    privilege_program: PathBuf,
    poll_interval: Duration,
    terminate_grace: Duration,
}

impl Default for Runner {
    fn default() -> Self {
        Self {
            privilege_program: PathBuf::from("/usr/bin/sudo"),
            poll_interval: Duration::from_millis(25),
            terminate_grace: Duration::from_millis(250),
        }
    }
}

impl Runner {
    pub fn new(privilege_program: impl Into<PathBuf>) -> Self {
        Self {
            privilege_program: privilege_program.into(),
            ..Self::default()
        }
    }

    pub fn run_sequence(
        &self,
        commands: &[CommandSpec],
        cancellation: &CancellationToken,
    ) -> Vec<TaskResult> {
        self.run_sequence_with(commands, cancellation, |_| {})
    }

    pub fn run_bounded_parallel(
        &self,
        tasks: &[CommandSpec],
        max_parallel: usize,
        cancellation: &CancellationToken,
    ) -> Vec<TaskResult> {
        self.run_bounded_parallel_with_outputs(tasks, max_parallel, cancellation, None)
    }

    pub fn run_bounded_parallel_with_outputs(
        &self,
        tasks: &[CommandSpec],
        max_parallel: usize,
        cancellation: &CancellationToken,
        outputs: Option<Vec<(File, File)>>,
    ) -> Vec<TaskResult> {
        self.run_parallel(tasks, max_parallel, cancellation, outputs, true)
    }

    pub(crate) fn run_parallel(
        &self,
        tasks: &[CommandSpec],
        max_parallel: usize,
        cancellation: &CancellationToken,
        outputs: Option<Vec<(File, File)>>,
        keep_output: bool,
    ) -> Vec<TaskResult> {
        if tasks.is_empty() {
            return Vec::new();
        }
        if outputs
            .as_ref()
            .is_some_and(|items| items.len() != tasks.len())
        {
            return tasks
                .iter()
                .map(|task| {
                    TaskResult::not_started(
                        &task.name,
                        TaskStatus::Error,
                        "parallel output count does not match task count",
                    )
                })
                .collect();
        }
        if max_parallel == 0 {
            return tasks
                .iter()
                .map(|task| {
                    TaskResult::not_started(
                        &task.name,
                        TaskStatus::Error,
                        "parallel process limit must be greater than zero",
                    )
                })
                .collect();
        }

        let outputs = outputs.map(|items| {
            items
                .into_iter()
                .map(|item| Mutex::new(Some(item)))
                .collect::<Vec<_>>()
        });
        let next_task = AtomicUsize::new(0);
        let results = (0..tasks.len())
            .map(|_| Mutex::new(None))
            .collect::<Vec<_>>();
        thread::scope(|scope| {
            for _ in 0..max_parallel.min(tasks.len()) {
                scope.spawn(|| {
                    loop {
                        let index = next_task.fetch_add(1, Ordering::Relaxed);
                        let Some(task) = tasks.get(index) else {
                            break;
                        };
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let output = outputs
                                .as_ref()
                                .and_then(|items| items.get(index))
                                .and_then(|item| {
                                    item.lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .take()
                                });
                            self.run_captured(task, cancellation, &mut |_| {}, output, keep_output)
                        }))
                        .unwrap_or_else(|_| {
                            TaskResult::not_started(
                                &task.name,
                                TaskStatus::Error,
                                "parallel worker panicked before returning a process result",
                            )
                        });
                        *results[index]
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
                    }
                });
            }
        });

        results
            .into_iter()
            .zip(tasks)
            .map(|(result, task)| {
                result
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .unwrap_or_else(|| {
                        TaskResult::not_started(
                            &task.name,
                            TaskStatus::Error,
                            "parallel worker exited without a process result",
                        )
                    })
            })
            .collect()
    }

    pub fn run_sequence_with<F>(
        &self,
        commands: &[CommandSpec],
        cancellation: &CancellationToken,
        mut observer: F,
    ) -> Vec<TaskResult>
    where
        F: FnMut(&ProcessEvent),
    {
        let mut results = Vec::with_capacity(commands.len());
        for command in commands {
            if cancellation.is_cancelled() {
                let result = TaskResult::not_started(
                    &command.name,
                    TaskStatus::Interrupted,
                    "not started because execution was interrupted",
                );
                observer(&ProcessEvent::Finished {
                    task_name: result.name.clone(),
                    status: result.status,
                    duration: result.duration,
                });
                results.push(result);
            } else {
                results.push(self.run_one_with(command, cancellation, &mut observer));
            }
        }
        results
    }

    pub fn run_one(&self, task: &CommandSpec, cancellation: &CancellationToken) -> TaskResult {
        self.run_one_with(task, cancellation, &mut |_| {})
    }

    pub fn run_one_with<F>(
        &self,
        task: &CommandSpec,
        cancellation: &CancellationToken,
        observer: &mut F,
    ) -> TaskResult
    where
        F: FnMut(&ProcessEvent),
    {
        self.run_one_with_output(task, cancellation, observer, None)
    }

    pub fn run_one_with_output<F>(
        &self,
        task: &CommandSpec,
        cancellation: &CancellationToken,
        observer: &mut F,
        output: Option<(File, File)>,
    ) -> TaskResult
    where
        F: FnMut(&ProcessEvent),
    {
        self.run_captured(task, cancellation, observer, output, true)
    }

    pub(crate) fn run_captured<F>(
        &self,
        task: &CommandSpec,
        cancellation: &CancellationToken,
        observer: &mut F,
        output: Option<(File, File)>,
        keep_output: bool,
    ) -> TaskResult
    where
        F: FnMut(&ProcessEvent),
    {
        let started = Instant::now();
        if cancellation.is_cancelled() {
            let result = TaskResult::not_started(
                &task.name,
                TaskStatus::Interrupted,
                "not started because execution was interrupted",
            );
            observer(&ProcessEvent::Finished {
                task_name: result.name.clone(),
                status: result.status,
                duration: result.duration,
            });
            return result;
        }
        if task.timeout.is_some_and(|timeout| timeout.is_zero()) {
            let result = TaskResult::not_started(
                &task.name,
                TaskStatus::Error,
                "timeout must be greater than zero",
            );
            observer(&ProcessEvent::Finished {
                task_name: result.name.clone(),
                status: result.status,
                duration: result.duration,
            });
            return result;
        }

        let mut command = match task.privilege {
            Privilege::None => Command::new(&task.program),
            Privilege::Required | Privilege::RequiredNonInteractive => {
                let mut command = Command::new(&self.privilege_program);
                if task.privilege == Privilege::RequiredNonInteractive {
                    command.arg("-n");
                }
                command.arg("--").arg(&task.program);
                command
            }
        };
        command.args(&task.args).stdin(Stdio::inherit());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        configure_process_group(&mut command);

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let result = TaskResult {
                    name: task.name.clone(),
                    status: TaskStatus::Error,
                    pid: None,
                    exit_code: None,
                    duration: started.elapsed(),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    error: Some(format!("cannot start {}: {error}", task.program.display())),
                };
                observer(&ProcessEvent::Finished {
                    task_name: result.name.clone(),
                    status: result.status,
                    duration: result.duration,
                });
                return result;
            }
        };
        let pid = child.id();
        observer(&ProcessEvent::Started {
            task_name: task.name.clone(),
            pid,
            started_at: started,
        });
        let (stdout_file, stderr_file) = match output {
            Some((stdout, stderr)) => (Some(stdout), Some(stderr)),
            None => (None, None),
        };
        let stdout_reader = read_stream(
            child.stdout.take(),
            task.interactive_io,
            false,
            stdout_file,
            keep_output,
        );
        let stderr_reader = read_stream(
            child.stderr.take(),
            task.interactive_io,
            true,
            stderr_file,
            keep_output,
        );
        let mut status = TaskStatus::Completed;
        let mut error = None;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(exit_status)) => break Some(exit_status),
                Ok(None) => {}
                Err(wait_error) => {
                    status = TaskStatus::Error;
                    error = Some(format!("cannot wait for process: {wait_error}"));
                    terminate(&mut child, self.terminate_grace, self.poll_interval);
                    break child.wait().ok();
                }
            }
            if cancellation.is_cancelled() {
                status = TaskStatus::Interrupted;
                terminate(&mut child, self.terminate_grace, self.poll_interval);
                break child.wait().ok();
            }
            if task
                .timeout
                .is_some_and(|timeout| started.elapsed() >= timeout)
            {
                status = TaskStatus::TimedOut;
                terminate(&mut child, self.terminate_grace, self.poll_interval);
                break child.wait().ok();
            }
            thread::sleep(self.poll_interval);
        };
        let stdout = join_stream(stdout_reader);
        let stderr = join_stream(stderr_reader);
        let stdout = match stdout {
            Ok(bytes) => bytes,
            Err(stream_error) => {
                error = Some(format!("cannot capture stdout: {stream_error}"));
                Vec::new()
            }
        };
        let stderr = match stderr {
            Ok(bytes) => bytes,
            Err(stream_error) => {
                error = Some(match error {
                    Some(previous) => format!("{previous}; cannot capture stderr: {stream_error}"),
                    None => format!("cannot capture stderr: {stream_error}"),
                });
                Vec::new()
            }
        };
        if error.is_some() && !matches!(status, TaskStatus::Interrupted | TaskStatus::TimedOut) {
            status = TaskStatus::Error;
        } else if status == TaskStatus::Completed {
            status = match exit_status.as_ref().and_then(ExitStatus::code) {
                Some(0) => TaskStatus::Completed,
                _ => TaskStatus::Failed,
            };
        }

        let result = TaskResult {
            name: task.name.clone(),
            status,
            pid: Some(pid),
            exit_code: exit_status.and_then(|result| result.code()),
            duration: started.elapsed(),
            stdout,
            stderr,
            error,
        };
        observer(&ProcessEvent::Finished {
            task_name: result.name.clone(),
            status: result.status,
            duration: result.duration,
        });
        result
    }
}

fn read_stream<R: Read + Send + 'static>(
    stream: Option<R>,
    forward_to_terminal: bool,
    stderr: bool,
    mut artifact: Option<File>,
    keep_output: bool,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut artifact_error = None;
        if let Some(mut stream) = stream {
            let mut buffer = [0u8; 8192];
            loop {
                let length = stream.read(&mut buffer)?;
                if length == 0 {
                    break;
                }
                if keep_output {
                    bytes.extend_from_slice(&buffer[..length]);
                }
                if artifact_error.is_none() {
                    if let Some(file) = &mut artifact {
                        if let Err(error) = file.write_all(&buffer[..length]) {
                            artifact_error = Some(error);
                        }
                    }
                }
                if forward_to_terminal {
                    if stderr {
                        let mut output = io::stderr().lock();
                        let _ = output.write_all(&buffer[..length]);
                        let _ = output.flush();
                    } else {
                        let mut output = io::stdout().lock();
                        let _ = output.write_all(&buffer[..length]);
                        let _ = output.flush();
                    }
                }
            }
        }
        if artifact_error.is_none() {
            if let Some(file) = &artifact {
                artifact_error = file.sync_all().err();
            }
        }
        if let Some(error) = artifact_error {
            return Err(error);
        }
        Ok(bytes)
    })
}

fn join_stream(reader: thread::JoinHandle<io::Result<Vec<u8>>>) -> io::Result<Vec<u8>> {
    reader
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("stream reader thread panicked")))
}

#[cfg(unix)]
fn configure_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(not(unix))]
fn configure_process_group(_command: &mut Command) {}

fn terminate(child: &mut Child, grace: Duration, poll_interval: Duration) {
    signal_process_group(child, false);
    let deadline = Instant::now() + grace;
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let _ = child.try_wait();
        thread::sleep(poll_interval);
    }
    signal_process_group(child, true);
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
    }
}

#[cfg(unix)]
fn signal_process_group(child: &Child, force: bool) {
    let signal = if force { libc::SIGKILL } else { libc::SIGTERM };
    let group = -(child.id() as libc::pid_t);
    // The child starts its own process group so descendants are cancelled together.
    unsafe {
        libc::kill(group, signal);
    }
}

#[cfg(not(unix))]
fn signal_process_group(child: &Child, _force: bool) {
    let _ = child.kill();
}
