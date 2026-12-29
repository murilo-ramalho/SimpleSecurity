//! A foreground clamd owned by one audit, using only a private Unix socket.

use crate::{
    clamav_config::private_daemon_config,
    runner::{CancellationToken, TaskResult, TaskStatus},
};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt},
        net::UnixStream,
        process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Eq, PartialEq)]
pub enum ExistingSocket {
    Present,
    Absent,
}

/// Inspect the configured socket without connecting or causing socket activation.
pub fn existing_socket(config: &Path) -> Result<ExistingSocket, String> {
    let contents = fs::read_to_string(config)
        .map_err(|e| format!("cannot read native ClamAV configuration: {e}"))?;
    let mut socket: Option<PathBuf> = None;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_ascii_whitespace();
        match words.next() {
            Some("TCPSocket" | "TCPAddr") => return Err("native ClamAV TCP endpoint is configured; cannot safely determine daemon availability".into()),
            Some("LocalSocket") => {
                let path = words.next().ok_or("LocalSocket has no path")?;
                if words.next().is_some() || !Path::new(path).is_absolute() { return Err("unsupported native LocalSocket path".into()); }
                let path = PathBuf::from(path);
                if socket.as_ref().is_some_and(|old| old != &path) { return Err("multiple different native ClamAV sockets are configured".into()); }
                socket = Some(path);
            }
            _ => {}
        }
    }
    let Some(path) = socket else {
        return Ok(ExistingSocket::Absent);
    };
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_socket() => Ok(ExistingSocket::Present),
        Ok(_) => Err(format!(
            "native ClamAV socket path is not a socket: {}",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ExistingSocket::Absent),
        Err(e) => Err(format!(
            "cannot inspect native ClamAV socket {}: {e}",
            path.display()
        )),
    }
}

#[derive(Clone, Debug)]
pub struct PrivateClamdSpec {
    pub program: PathBuf,
    pub native_config: PathBuf,
    pub temp_base: PathBuf,
    pub timeout: Duration,
}

#[derive(Debug)]
pub struct PrivateClamd {
    directory: PathBuf,
    child: Option<Child>,
    started: Instant,
    overridden: Vec<String>,
    captured: Option<(File, File)>,
    keep_output: bool,
}

impl PrivateClamd {
    pub fn start(
        spec: &PrivateClamdSpec,
        cancellation: &CancellationToken,
    ) -> Result<Self, Box<TaskResult>> {
        Self::start_with_output(spec, cancellation, None)
    }

    pub fn start_with_output(
        spec: &PrivateClamdSpec,
        cancellation: &CancellationToken,
        output: Option<(File, File)>,
    ) -> Result<Self, Box<TaskResult>> {
        Self::start_captured(spec, cancellation, output, true)
    }

    pub(crate) fn start_captured(
        spec: &PrivateClamdSpec,
        cancellation: &CancellationToken,
        output: Option<(File, File)>,
        keep_output: bool,
    ) -> Result<Self, Box<TaskResult>> {
        let started = Instant::now();
        let failure = |status, error: String| {
            Box::new(TaskResult {
                name: "clamav-private-daemon".into(),
                status,
                pid: None,
                exit_code: None,
                duration: started.elapsed(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                error: Some(error),
            })
        };
        if cancellation.is_cancelled() {
            return Err(failure(
                TaskStatus::Interrupted,
                "private daemon startup interrupted".into(),
            ));
        }
        if spec.timeout.is_zero() {
            return Err(failure(
                TaskStatus::Error,
                "private daemon timeout must be positive".into(),
            ));
        }
        let native = fs::read_to_string(&spec.native_config).map_err(|e| {
            failure(
                TaskStatus::Error,
                format!("cannot read native ClamAV configuration: {e}"),
            )
        })?;
        let mut directory = None;
        for _ in 0..32 {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let candidate = spec
                .temp_base
                .join(format!("ss-clamd-{}-{id}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    directory = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(failure(
                        TaskStatus::Error,
                        format!("cannot create private ClamAV directory: {e}"),
                    ));
                }
            }
        }
        let directory = directory.ok_or_else(|| {
            failure(
                TaskStatus::Error,
                "cannot allocate private ClamAV directory".into(),
            )
        })?;
        let mut daemon = Self {
            directory,
            child: None,
            started,
            overridden: Vec::new(),
            captured: None,
            keep_output,
        };
        let config = private_daemon_config(&native, &daemon.directory.join("clamd.sock"))
            .map_err(|e| failure(TaskStatus::Error, e))?;
        daemon.overridden = config.overridden;
        let mut config_file = private_file(&daemon.config_path()).map_err(|e| {
            failure(
                TaskStatus::Error,
                format!("cannot create private ClamAV configuration: {e}"),
            )
        })?;
        config_file
            .write_all(config.contents.as_bytes())
            .map_err(|e| {
                failure(
                    TaskStatus::Error,
                    format!("cannot write private ClamAV configuration: {e}"),
                )
            })?;
        drop(config_file);
        let (stdout, stderr) = if let Some((stdout, stderr)) = output {
            daemon.captured = Some((
                stdout.try_clone().map_err(|e| {
                    failure(
                        TaskStatus::Error,
                        format!("cannot capture clamd output: {e}"),
                    )
                })?,
                stderr.try_clone().map_err(|e| {
                    failure(
                        TaskStatus::Error,
                        format!("cannot capture clamd errors: {e}"),
                    )
                })?,
            ));
            (stdout, stderr)
        } else {
            let stdout = private_file(&daemon.directory.join("stdout")).map_err(|e| {
                failure(
                    TaskStatus::Error,
                    format!("cannot capture clamd output: {e}"),
                )
            })?;
            let stderr = private_file(&daemon.directory.join("stderr")).map_err(|e| {
                failure(
                    TaskStatus::Error,
                    format!("cannot capture clamd errors: {e}"),
                )
            })?;
            (stdout, stderr)
        };
        let child = Command::new(&spec.program)
            .args(["--foreground", "--config-file"])
            .arg(daemon.config_path())
            .process_group(0)
            .env("TMPDIR", &daemon.directory)
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDNAMES")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|e| {
                failure(
                    TaskStatus::Error,
                    format!("cannot start private clamd: {e}"),
                )
            })?;
        daemon.child = Some(child);
        loop {
            if cancellation.is_cancelled() {
                return Err(Box::new(daemon.failed(
                    TaskStatus::Interrupted,
                    "private daemon startup interrupted",
                )));
            }
            match daemon.child.as_mut().expect("owned child").try_wait() {
                Ok(Some(status)) => {
                    return Err(Box::new(daemon.failed(
                        TaskStatus::Error,
                        &format!("private clamd exited before readiness: {status}"),
                    )));
                }
                Err(e) => {
                    return Err(Box::new(daemon.failed(
                        TaskStatus::Error,
                        &format!("cannot inspect private clamd: {e}"),
                    )));
                }
                Ok(None) => {}
            }
            if ping(&daemon.directory.join("clamd.sock")) {
                return Ok(daemon);
            }
            if started.elapsed() >= spec.timeout {
                return Err(Box::new(
                    daemon.failed(TaskStatus::TimedOut, "private clamd readiness timed out"),
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }
    pub fn config_path(&self) -> PathBuf {
        self.directory.join("clamd.conf")
    }

    fn failed(mut self, status: TaskStatus, message: &str) -> TaskResult {
        let mut result = self.terminate();
        result.status = status;
        result.error = Some(match result.error.take() {
            Some(cleanup) => format!("{message}; cleanup: {cleanup}"),
            None => message.into(),
        });
        result
    }

    pub fn stop(mut self) -> TaskResult {
        self.terminate()
    }

    fn terminate(&mut self) -> TaskResult {
        let mut result = TaskResult {
            name: "clamav-private-daemon".into(),
            status: TaskStatus::Completed,
            pid: None,
            exit_code: None,
            duration: self.started.elapsed(),
            stdout: Vec::new(),
            stderr: Vec::new(),
            error: None,
        };
        if let Some(mut child) = self.child.take() {
            result.pid = Some(child.id());
            match child.try_wait() {
                Ok(Some(status)) => {
                    result.status = TaskStatus::Error;
                    result.exit_code = status.code();
                    result.error = Some("private clamd exited unexpectedly".into());
                }
                Ok(None) => {
                    let signal_result =
                        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
                    if signal_result != 0 {
                        result.status = TaskStatus::Error;
                        result.error = Some(format!(
                            "cannot terminate private clamd: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                    let deadline = Instant::now() + Duration::from_secs(3);
                    loop {
                        match child.try_wait() {
                            Ok(Some(status)) => {
                                result.exit_code = status.code();
                                if !clean_shutdown(status) {
                                    result.status = TaskStatus::Error;
                                    result.error = Some(format!(
                                        "private clamd exited abnormally during cleanup: {status}"
                                    ));
                                }
                                break;
                            }
                            Ok(None) if Instant::now() < deadline => {
                                thread::sleep(Duration::from_millis(25))
                            }
                            _ => {
                                let _ = child.kill();
                                let _ = child.wait();
                                result.status = TaskStatus::Error;
                                result.error = Some("private clamd did not stop cleanly".into());
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    result.status = TaskStatus::Error;
                    result.error =
                        Some(format!("cannot inspect private clamd during cleanup: {e}"));
                }
            }
        }
        let captured = self.captured.take();
        let (stdout_bytes, stderr_bytes, mut stdout_handle) =
            if let Some((mut out, mut err)) = captured {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                let out_result = out.sync_all().and_then(|_| {
                    if self.keep_output {
                        out.seek(SeekFrom::Start(0))?;
                        out.read_to_end(&mut stdout)?;
                    }
                    Ok(stdout)
                });
                let err_result = err.sync_all().and_then(|_| {
                    if self.keep_output {
                        err.seek(SeekFrom::Start(0))?;
                        err.read_to_end(&mut stderr)?;
                    }
                    Ok(stderr)
                });
                (out_result, err_result, Some(out))
            } else {
                (
                    fs::read(self.directory.join("stdout")),
                    fs::read(self.directory.join("stderr")),
                    None,
                )
            };
        match stdout_bytes {
            Ok(bytes) => result.stdout = bytes,
            Err(error) => record_error(
                &mut result,
                format!("cannot read private clamd stdout: {error}"),
            ),
        }
        if !self.overridden.is_empty() {
            let note = format!(
                "\nPrivate daemon overrides native infrastructure directives: {}\n",
                self.overridden.join(", ")
            );
            if self.keep_output {
                result.stdout.extend_from_slice(note.as_bytes());
            }
            if let Some(file) = &mut stdout_handle {
                if let Err(error) = file
                    .seek(SeekFrom::End(0))
                    .and_then(|_| file.write_all(note.as_bytes()))
                    .and_then(|_| file.sync_all())
                {
                    record_error(
                        &mut result,
                        format!("cannot write private clamd summary: {error}"),
                    );
                }
            }
        }
        match stderr_bytes {
            Ok(bytes) => result.stderr = bytes,
            Err(error) => record_error(
                &mut result,
                format!("cannot read private clamd stderr: {error}"),
            ),
        }
        result.duration = self.started.elapsed();
        if let Err(e) = fs::remove_dir_all(&self.directory) {
            record_error(
                &mut result,
                format!("cannot remove private ClamAV directory: {e}"),
            );
        }
        result
    }
}

fn record_error(result: &mut TaskResult, message: String) {
    result.status = TaskStatus::Error;
    result.error = Some(match result.error.take() {
        Some(previous) => format!("{previous}; {message}"),
        None => message,
    });
}

impl Drop for PrivateClamd {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.terminate();
        } else {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn clean_shutdown(status: std::process::ExitStatus) -> bool {
    status.success() || status.signal() == Some(libc::SIGTERM)
}

fn ping(path: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(path) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    if stream.write_all(b"zPING\0").is_err() {
        return false;
    }
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).is_ok() && &reply == b"PONG\0"
}

#[cfg(test)]
mod tests {
    use super::clean_shutdown;
    use std::{os::unix::process::ExitStatusExt, process::ExitStatus};

    #[test]
    fn recognizes_only_normal_exit_or_requested_sigterm_as_clean_shutdown() {
        assert!(clean_shutdown(ExitStatus::from_raw(0)));
        assert!(clean_shutdown(ExitStatus::from_raw(libc::SIGTERM)));
        assert!(!clean_shutdown(ExitStatus::from_raw(7 << 8)));
        assert!(!clean_shutdown(ExitStatus::from_raw(libc::SIGKILL)));
    }
}
