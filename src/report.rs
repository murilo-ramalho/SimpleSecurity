use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::private_clamd::{ExistingSocket, PrivateClamd, PrivateClamdSpec, existing_socket};
use crate::runner::{CancellationToken, CommandSpec, ProcessEvent, Runner, TaskResult, TaskStatus};

static NEXT_REPORT_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Running,
    Completed,
    Interrupted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Error,
    TimedOut,
    Skipped,
    Interrupted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Threat,
    Warning,
    Error,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Finding {
    pub severity: FindingSeverity,
    pub message: String,
}

impl Finding {
    pub fn new(severity: FindingSeverity, message: impl Into<String>) -> Self {
        Self {
            severity,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReportSummary {
    pub threats: usize,
    pub warnings: usize,
    pub errors: usize,
    pub completed: usize,
    pub skipped: usize,
    pub interrupted: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CheckReport {
    pub name: String,
    pub status: CheckStatus,
    pub pid: Option<u32>,
    pub started_at_unix_ms: Option<u128>,
    pub duration_ms: Option<u128>,
    pub exit_code: Option<i32>,
    pub stdout_file: Option<String>,
    pub stderr_file: Option<String>,
    pub error: Option<String>,
    pub note: Option<String>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub processes: Vec<SubprocessReport>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SubprocessReport {
    pub name: String,
    pub status: String,
    pub pid: Option<u32>,
    pub duration_ms: u128,
    pub exit_code: Option<i32>,
    pub stdout_file: String,
    pub stderr_file: String,
    pub error: Option<String>,
}

pub struct ParallelExecution<'a> {
    pub check_name: &'a str,
    pub commands: &'a [CommandSpec],
    pub max_parallel: usize,
    pub preflight: Option<CommandSpec>,
    pub lifecycle: Option<DaemonLifecycle>,
    pub aggregate: fn(&[TaskResult]) -> TaskResult,
}

pub struct DaemonLifecycle {
    pub inspect: CommandSpec,
    pub is_active: fn(&TaskResult) -> Option<bool>,
    pub private: Option<PrivateClamdSpec>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuditReport {
    pub schema_version: u32,
    pub id: String,
    pub profile: String,
    pub scope: Vec<String>,
    pub started_at_unix_ms: u128,
    pub finished_at_unix_ms: Option<u128>,
    pub duration_ms: Option<u128>,
    pub status: AuditStatus,
    pub interruption_signal: Option<i32>,
    pub checks: Vec<CheckReport>,
    pub summary: ReportSummary,
}

impl AuditReport {
    pub fn exit_code(&self) -> u8 {
        if self.status == AuditStatus::Interrupted {
            return if self.interruption_signal == Some(libc::SIGTERM) {
                143
            } else {
                130
            };
        }
        let incomplete = self.status == AuditStatus::Running
            || self.summary.skipped > 0
            || self.summary.interrupted > 0
            || self
                .checks
                .iter()
                .any(|check| matches!(check.status, CheckStatus::Pending | CheckStatus::Running));
        if self.summary.threats > 0 {
            if self.summary.errors > 0 || incomplete {
                4
            } else {
                3
            }
        } else if self.summary.errors > 0 || incomplete {
            2
        } else if self.summary.warnings > 0 {
            1
        } else {
            0
        }
    }

    fn refresh_summary(&mut self) {
        let mut summary = ReportSummary::default();
        for check in &self.checks {
            match check.status {
                CheckStatus::Completed => summary.completed += 1,
                CheckStatus::Failed | CheckStatus::Error | CheckStatus::TimedOut => {}
                CheckStatus::Skipped => summary.skipped += 1,
                CheckStatus::Interrupted => summary.interrupted += 1,
                CheckStatus::Pending | CheckStatus::Running => {}
            }
            let mut finding_errors = 0;
            for finding in &check.findings {
                match finding.severity {
                    FindingSeverity::Threat => summary.threats += 1,
                    FindingSeverity::Warning => summary.warnings += 1,
                    FindingSeverity::Error => finding_errors += 1,
                }
            }
            summary.errors += if matches!(
                check.status,
                CheckStatus::Failed | CheckStatus::Error | CheckStatus::TimedOut
            ) {
                finding_errors.max(1)
            } else {
                finding_errors
            };
        }
        self.summary = summary;
    }
}

#[derive(Clone, Debug)]
pub struct ReportStore {
    root: PathBuf,
}

impl ReportStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn from_environment() -> Result<Self, String> {
        let state_home = match env::var_os("XDG_STATE_HOME").filter(|value| !value.is_empty()) {
            Some(path) => PathBuf::from(path),
            None => {
                let home = env::var_os("HOME")
                    .filter(|value| !value.is_empty())
                    .ok_or("cannot determine report location: set XDG_STATE_HOME or HOME")?;
                PathBuf::from(home).join(".local/state")
            }
        };
        if !state_home.is_absolute() {
            return Err("report state directory must be an absolute path".into());
        }
        Ok(Self::new(state_home.join("simplesecurity").join("reports")))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn create<I, S>(
        &self,
        profile: impl Into<String>,
        scope: Vec<String>,
        checks: I,
    ) -> Result<ReportWriter, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        ensure_private_directory(&self.root)?;
        let now = SystemTime::now();
        let id = report_id(now);
        let report_dir = self.root.join(&id);
        fs::create_dir(&report_dir).map_err(|error| {
            format!(
                "cannot create report directory {}: {error}",
                report_dir.display()
            )
        })?;
        set_directory_permissions(&report_dir)?;
        let report = AuditReport {
            schema_version: 1,
            id,
            profile: profile.into(),
            scope,
            started_at_unix_ms: unix_ms(now),
            finished_at_unix_ms: None,
            duration_ms: None,
            status: AuditStatus::Running,
            interruption_signal: None,
            checks: checks
                .into_iter()
                .map(|name| CheckReport {
                    name: name.into(),
                    status: CheckStatus::Pending,
                    pid: None,
                    started_at_unix_ms: None,
                    duration_ms: None,
                    exit_code: None,
                    stdout_file: None,
                    stderr_file: None,
                    error: None,
                    note: None,
                    findings: Vec::new(),
                    processes: Vec::new(),
                })
                .collect(),
            summary: ReportSummary::default(),
        };
        let mut writer = ReportWriter {
            directory: report_dir,
            report,
            started_at: now,
        };
        writer.persist()?;
        Ok(writer)
    }

    pub fn latest(&self) -> Result<Option<AuditReport>, String> {
        let Some(path) = self.latest_manifest_path()? else {
            return Ok(None);
        };
        let bytes = fs::read(&path)
            .map_err(|error| format!("cannot read report {}: {error}", path.display()))?;
        let report: AuditReport = serde_json::from_slice(&bytes)
            .map_err(|error| format!("cannot parse report {}: {error}", path.display()))?;
        Ok(Some(report))
    }

    pub fn render_latest(&self) -> Result<Option<String>, String> {
        let Some(path) = self.latest_manifest_path()? else {
            return Ok(None);
        };
        let bytes = fs::read(&path)
            .map_err(|error| format!("cannot read report {}: {error}", path.display()))?;
        let report: AuditReport = serde_json::from_slice(&bytes)
            .map_err(|error| format!("cannot parse report {}: {error}", path.display()))?;
        let directory = path
            .parent()
            .ok_or_else(|| "invalid report directory".to_owned())?;
        render_report(&report, directory).map(Some)
    }

    fn latest_manifest_path(&self) -> Result<Option<PathBuf>, String> {
        let root_metadata = match fs::symlink_metadata(&self.root) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "cannot read report directory {}: {error}",
                    self.root.display()
                ));
            }
        };
        if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
            return Err(format!(
                "report location is not a real directory: {}",
                self.root.display()
            ));
        }

        let mut manifests = Vec::new();
        for entry in fs::read_dir(&self.root)
            .map_err(|error| format!("cannot list reports {}: {error}", self.root.display()))?
        {
            let entry = entry.map_err(|error| format!("cannot list reports: {error}"))?;
            let entry_type = entry
                .file_type()
                .map_err(|error| format!("cannot inspect report entry: {error}"))?;
            if !entry_type.is_dir() {
                continue;
            }
            let manifest = entry.path().join("report.json");
            let metadata = match fs::symlink_metadata(&manifest) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                    metadata
                }
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(format!(
                        "cannot inspect report {}: {error}",
                        manifest.display()
                    ));
                }
            };
            let modified = metadata.modified().unwrap_or(UNIX_EPOCH);
            manifests.push((modified, manifest));
        }
        manifests.sort_by_key(|manifest| manifest.0);
        Ok(manifests.pop().map(|(_, path)| path))
    }
}

#[derive(Debug)]
pub struct ReportWriter {
    directory: PathBuf,
    report: AuditReport,
    started_at: SystemTime,
}

impl ReportWriter {
    pub fn report(&self) -> &AuditReport {
        &self.report
    }

    pub fn report_dir(&self) -> &Path {
        &self.directory
    }

    pub fn report_path(&self) -> PathBuf {
        self.directory.join("report.json")
    }

    pub fn execute_recorded<F>(
        &mut self,
        runner: &Runner,
        command: &CommandSpec,
        cancellation: &CancellationToken,
        classify: F,
    ) -> Result<TaskResult, String>
    where
        F: FnOnce(&TaskResult) -> Vec<Finding>,
    {
        let (stdout_file, stderr_file) = self.prepare_stream_artifacts(&command.name)?;
        let mut start_error = None;
        let result = {
            let mut observer = |event: &ProcessEvent| {
                if let ProcessEvent::Started { task_name, pid, .. } = event {
                    if let Err(error) = self.start_check(task_name, Some(*pid)) {
                        start_error = Some(error);
                        cancellation.cancel();
                    }
                }
            };
            runner.run_one_with_output(
                command,
                cancellation,
                &mut observer,
                Some((stdout_file, stderr_file)),
            )
        };
        if let Some(error) = start_error {
            return Err(format!("cannot persist check start: {error}"));
        }
        self.record_streamed_result(&result, classify(&result))?;
        Ok(result)
    }

    pub fn execute_sequence<F>(
        &mut self,
        runner: &Runner,
        commands: &[CommandSpec],
        cancellation: &CancellationToken,
        classify: F,
    ) -> Result<Vec<TaskResult>, String>
    where
        F: FnMut(&TaskResult) -> Vec<Finding>,
    {
        self.execute_sequence_with_parallel(runner, commands, cancellation, None, classify)
    }

    pub fn execute_sequence_with_parallel<F>(
        &mut self,
        runner: &Runner,
        commands: &[CommandSpec],
        cancellation: &CancellationToken,
        parallel: Option<ParallelExecution<'_>>,
        mut classify: F,
    ) -> Result<Vec<TaskResult>, String>
    where
        F: FnMut(&TaskResult) -> Vec<Finding>,
    {
        self.ensure_running()?;
        let expected = self
            .report
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Pending)
            .map(|check| check.name.as_str())
            .collect::<Vec<_>>();
        let actual = commands
            .iter()
            .map(|command| command.name.as_str())
            .collect::<Vec<_>>();
        if expected != actual {
            return Err("report checks must match the command sequence".into());
        }

        if let Some(parallel) = &parallel {
            if parallel.max_parallel == 0 || parallel.commands.is_empty() {
                return Err(
                    "parallel execution needs commands and a positive process limit".into(),
                );
            }
            if !commands
                .iter()
                .any(|command| command.name == parallel.check_name)
            {
                return Err("parallel check is not present in the report command sequence".into());
            }
        }

        let mut results = Vec::with_capacity(commands.len());
        for command in commands {
            if let Some(parallel) = parallel
                .as_ref()
                .filter(|parallel| parallel.check_name == command.name)
            {
                self.start_check(&command.name, None)?;
                let check_started = Instant::now();
                let mut subprocess_results = Vec::new();
                let mut streamed_workers = std::collections::HashSet::new();
                let mut privilege_ready = parallel.preflight.is_none();
                let mut can_run_workers = true;
                let mut private_daemon = None;
                let mut private_index = None;
                if let Some(lifecycle) = &parallel.lifecycle {
                    let position = subprocess_results.len();
                    let output = self.prepare_subprocess_artifacts(
                        &command.name,
                        position,
                        &lifecycle.inspect.name,
                    )?;
                    streamed_workers.insert(position);
                    let mut state = runner.run_one_with_output(
                        &lifecycle.inspect,
                        cancellation,
                        &mut |_| {},
                        Some(output),
                    );
                    let active = (lifecycle.is_active)(&state);
                    if active == Some(false) && lifecycle.private.is_none() {
                        state.status = TaskStatus::Error;
                        state.error = Some(
                            "ClamAV service is inactive and no private daemon is available".into(),
                        );
                    }
                    subprocess_results.push(state);
                    match active {
                        Some(true) => {}
                        Some(false) | None if lifecycle.private.is_some() => {
                            if let Some(spec) = &lifecycle.private {
                                match existing_socket(&spec.native_config) {
                                    Ok(ExistingSocket::Present) => {}
                                    Ok(ExistingSocket::Absent) => {
                                        let position = subprocess_results.len();
                                        let output = self.prepare_subprocess_artifacts(
                                            &command.name,
                                            position,
                                            "clamav-private-daemon",
                                        )?;
                                        streamed_workers.insert(position);
                                        match PrivateClamd::start_with_output(
                                            spec,
                                            cancellation,
                                            Some(output),
                                        ) {
                                            Ok(daemon) => {
                                                private_index = Some(position);
                                                private_daemon = Some(daemon);
                                                subprocess_results.push(TaskResult {
                                                    name: "clamav-private-daemon".into(),
                                                    status: TaskStatus::Completed,
                                                    pid: None,
                                                    exit_code: None,
                                                    duration: Duration::ZERO,
                                                    stdout: Vec::new(),
                                                    stderr: Vec::new(),
                                                    error: None,
                                                });
                                            }
                                            Err(result) => {
                                                subprocess_results.push(*result);
                                                can_run_workers = false;
                                            }
                                        }
                                    }
                                    Err(reason) => {
                                        let state = subprocess_results
                                            .last_mut()
                                            .expect("state was recorded");
                                        state.status = TaskStatus::Error;
                                        state.error = Some(reason);
                                        can_run_workers = false;
                                    }
                                }
                            } else {
                                can_run_workers = false;
                            }
                        }
                        Some(false) => can_run_workers = false,
                        // Without a private daemon executable, still try an existing daemon.
                        None => can_run_workers = true,
                    }
                }

                if can_run_workers && !privilege_ready {
                    if let Some(preflight) = &parallel.preflight {
                        let position = subprocess_results.len();
                        let output = self.prepare_subprocess_artifacts(
                            &command.name,
                            position,
                            &preflight.name,
                        )?;
                        streamed_workers.insert(position);
                        let result = runner.run_one_with_output(
                            preflight,
                            cancellation,
                            &mut |_| {},
                            Some(output),
                        );
                        privilege_ready =
                            result.status == TaskStatus::Completed && result.exit_code == Some(0);
                        subprocess_results.push(result);
                    }
                    can_run_workers = privilege_ready;
                }
                if can_run_workers {
                    let mut workers = parallel.commands.to_vec();
                    if let Some(daemon) = &private_daemon {
                        for worker in &mut workers {
                            worker.args.push("--config-file".into());
                            worker.args.push(daemon.config_path().into_os_string());
                        }
                    }
                    let check_index = self
                        .report
                        .checks
                        .iter()
                        .position(|check| check.name == command.name)
                        .ok_or("missing parallel check")?;
                    let mut outputs = Vec::with_capacity(workers.len());
                    for (worker_index, worker) in workers.iter().enumerate() {
                        let process_index = subprocess_results.len() + worker_index;
                        let stdout =
                            format!("check-{check_index:03}-worker-{process_index:03}-stdout.bin");
                        let stderr =
                            format!("check-{check_index:03}-worker-{process_index:03}-stderr.bin");
                        outputs.push((
                            private_file(&self.directory.join(&stdout), true)?,
                            private_file(&self.directory.join(&stderr), true)?,
                        ));
                        self.report.checks[check_index]
                            .processes
                            .push(SubprocessReport {
                                name: worker.name.clone(),
                                status: "Pending".into(),
                                pid: None,
                                duration_ms: 0,
                                exit_code: None,
                                stdout_file: stdout,
                                stderr_file: stderr,
                                error: None,
                            });
                        streamed_workers.insert(process_index);
                    }
                    self.persist()?;
                    subprocess_results.extend(runner.run_bounded_parallel_with_outputs(
                        &workers,
                        parallel.max_parallel,
                        cancellation,
                        Some(outputs),
                    ));
                }
                if let Some(daemon) = private_daemon {
                    subprocess_results[private_index.expect("private daemon result is reserved")] =
                        daemon.stop();
                }
                let mut result = (parallel.aggregate)(&subprocess_results);
                result.duration = check_started.elapsed();
                self.record_parallel_result_inner(
                    &result,
                    &subprocess_results,
                    classify(&result),
                    &streamed_workers,
                )?;
                results.push(result);
                continue;
            }
            let result = self.execute_recorded(runner, command, cancellation, &mut classify)?;
            results.push(result);
        }

        if cancellation.is_cancelled() {
            self.interrupt_with_signal(
                cancellation.signal().unwrap_or(signal_hook::consts::SIGINT),
            )?;
        } else {
            self.complete()?;
        }
        Ok(results)
    }

    pub fn start_check(&mut self, name: &str, pid: Option<u32>) -> Result<(), String> {
        self.ensure_running()?;
        let check = self
            .report
            .checks
            .iter_mut()
            .find(|check| check.name == name && check.status == CheckStatus::Pending)
            .ok_or_else(|| format!("no pending check named {name}"))?;
        check.status = CheckStatus::Running;
        check.pid = pid;
        check.started_at_unix_ms = Some(unix_ms(SystemTime::now()));
        self.persist()
    }

    pub fn record_result(
        &mut self,
        result: &TaskResult,
        findings: Vec<Finding>,
    ) -> Result<(), String> {
        self.record_result_inner(result, findings, false, true)
    }

    fn record_streamed_result(
        &mut self,
        result: &TaskResult,
        findings: Vec<Finding>,
    ) -> Result<(), String> {
        self.record_result_inner(result, findings, true, true)
    }

    fn prepare_stream_artifacts(&mut self, name: &str) -> Result<(File, File), String> {
        let index = self
            .report
            .checks
            .iter()
            .position(|check| check.name == name && check.status == CheckStatus::Pending)
            .ok_or_else(|| format!("no pending check named {name}"))?;
        let stdout = format!("check-{index:03}-stdout.bin");
        let stderr = format!("check-{index:03}-stderr.bin");
        let out = private_file(&self.directory.join(&stdout), true)?;
        let err = private_file(&self.directory.join(&stderr), true)?;
        self.report.checks[index].stdout_file = Some(stdout);
        self.report.checks[index].stderr_file = Some(stderr);
        self.persist()?;
        Ok((out, err))
    }

    fn prepare_subprocess_artifacts(
        &mut self,
        check_name: &str,
        process_index: usize,
        process_name: &str,
    ) -> Result<(File, File), String> {
        let check_index = self
            .report
            .checks
            .iter()
            .position(|check| check.name == check_name && check.status == CheckStatus::Running)
            .ok_or("missing running parallel check")?;
        let stdout = format!("check-{check_index:03}-worker-{process_index:03}-stdout.bin");
        let stderr = format!("check-{check_index:03}-worker-{process_index:03}-stderr.bin");
        let out = private_file(&self.directory.join(&stdout), true)?;
        let err = private_file(&self.directory.join(&stderr), true)?;
        self.report.checks[check_index]
            .processes
            .push(SubprocessReport {
                name: process_name.to_owned(),
                status: "Pending".into(),
                pid: None,
                duration_ms: 0,
                exit_code: None,
                stdout_file: stdout,
                stderr_file: stderr,
                error: None,
            });
        self.persist()?;
        Ok((out, err))
    }

    fn record_result_inner(
        &mut self,
        result: &TaskResult,
        findings: Vec<Finding>,
        streamed: bool,
        persist: bool,
    ) -> Result<(), String> {
        self.ensure_running()?;
        let (index, check) = self
            .report
            .checks
            .iter_mut()
            .enumerate()
            .find(|(_, check)| {
                check.name == result.name
                    && matches!(check.status, CheckStatus::Pending | CheckStatus::Running)
            })
            .ok_or_else(|| format!("no pending or running check named {}", result.name))?;
        let stdout_file = format!("check-{index:03}-stdout.bin");
        let stderr_file = format!("check-{index:03}-stderr.bin");
        if !streamed {
            write_private_file(&self.directory.join(&stdout_file), &result.stdout)?;
            write_private_file(&self.directory.join(&stderr_file), &result.stderr)?;
        }

        check.status = match result.status {
            TaskStatus::Completed => CheckStatus::Completed,
            TaskStatus::Failed
                if result.exit_code == Some(1)
                    && findings
                        .iter()
                        .any(|finding| finding.severity == FindingSeverity::Threat) =>
            {
                CheckStatus::Completed
            }
            TaskStatus::Failed => CheckStatus::Failed,
            TaskStatus::Error => CheckStatus::Error,
            TaskStatus::TimedOut => CheckStatus::TimedOut,
            TaskStatus::Interrupted => CheckStatus::Interrupted,
        };
        check.pid = result.pid.or(check.pid);
        check.duration_ms = Some(result.duration.as_millis());
        check.exit_code = result.exit_code;
        check.stdout_file = Some(stdout_file);
        check.stderr_file = Some(stderr_file);
        check.error = result.error.clone();
        check.findings = findings;
        if persist { self.persist() } else { Ok(()) }
    }

    pub fn record_parallel_result(
        &mut self,
        result: &TaskResult,
        subprocesses: &[TaskResult],
        findings: Vec<Finding>,
    ) -> Result<(), String> {
        self.record_parallel_result_inner(
            result,
            subprocesses,
            findings,
            &std::collections::HashSet::new(),
        )
    }

    fn record_parallel_result_inner(
        &mut self,
        result: &TaskResult,
        subprocesses: &[TaskResult],
        findings: Vec<Finding>,
        streamed_workers: &std::collections::HashSet<usize>,
    ) -> Result<(), String> {
        let index = self
            .report
            .checks
            .iter()
            .position(|check| {
                check.name == result.name
                    && matches!(check.status, CheckStatus::Pending | CheckStatus::Running)
            })
            .ok_or_else(|| format!("no pending or running check named {}", result.name))?;
        let mut process_reports = Vec::with_capacity(subprocesses.len());
        for (worker_index, subprocess) in subprocesses.iter().enumerate() {
            let stdout_file = format!("check-{index:03}-worker-{worker_index:03}-stdout.bin");
            let stderr_file = format!("check-{index:03}-worker-{worker_index:03}-stderr.bin");
            if !streamed_workers.contains(&worker_index) {
                write_private_file(&self.directory.join(&stdout_file), &subprocess.stdout)?;
                write_private_file(&self.directory.join(&stderr_file), &subprocess.stderr)?;
            }
            process_reports.push(SubprocessReport {
                name: subprocess.name.clone(),
                status: format!("{:?}", subprocess.status),
                pid: subprocess.pid,
                duration_ms: subprocess.duration.as_millis(),
                exit_code: subprocess.exit_code,
                stdout_file,
                stderr_file,
                error: subprocess.error.clone(),
            });
        }
        self.record_result_inner(result, findings, false, false)?;
        self.report.checks[index].processes = process_reports;
        self.persist()
    }

    pub fn skip_check(&mut self, name: &str, reason: impl Into<String>) -> Result<(), String> {
        self.ensure_running()?;
        let check = self
            .report
            .checks
            .iter_mut()
            .find(|check| check.name == name && check.status == CheckStatus::Pending)
            .ok_or_else(|| format!("no pending check named {name}"))?;
        check.status = CheckStatus::Skipped;
        check.note = Some(reason.into());
        self.persist()
    }

    pub fn complete(&mut self) -> Result<(), String> {
        self.ensure_running()?;
        if self
            .report
            .checks
            .iter()
            .any(|check| matches!(check.status, CheckStatus::Pending | CheckStatus::Running))
        {
            return Err("cannot complete report while checks are pending or running".into());
        }
        self.report.status = AuditStatus::Completed;
        self.report.finished_at_unix_ms = Some(unix_ms(SystemTime::now()));
        self.report.duration_ms = Some(
            self.started_at
                .elapsed()
                .unwrap_or(Duration::ZERO)
                .as_millis(),
        );
        self.persist()
    }

    pub fn interrupt(&mut self) -> Result<(), String> {
        self.interrupt_with_signal(signal_hook::consts::SIGINT)
    }

    pub fn interrupt_with_signal(&mut self, signal: i32) -> Result<(), String> {
        self.ensure_running()?;
        if signal != signal_hook::consts::SIGINT && signal != signal_hook::consts::SIGTERM {
            return Err("only SIGINT and SIGTERM are supported interruption signals".into());
        }
        for check in &mut self.report.checks {
            if matches!(check.status, CheckStatus::Pending | CheckStatus::Running) {
                check.status = CheckStatus::Interrupted;
            }
        }
        self.report.status = AuditStatus::Interrupted;
        self.report.interruption_signal = Some(signal);
        self.report.finished_at_unix_ms = Some(unix_ms(SystemTime::now()));
        self.report.duration_ms = Some(
            self.started_at
                .elapsed()
                .unwrap_or(Duration::ZERO)
                .as_millis(),
        );
        self.persist()
    }

    fn ensure_running(&self) -> Result<(), String> {
        if self.report.status != AuditStatus::Running {
            return Err("report is already finalized".into());
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<(), String> {
        self.report.refresh_summary();
        let bytes = serde_json::to_vec_pretty(&self.report)
            .map_err(|error| format!("cannot serialize report: {error}"))?;
        let temporary_path = self.directory.join(".report.json.tmp");
        let mut file = private_file(&temporary_path, false)?;
        file.write_all(&bytes)
            .map_err(|error| format!("cannot write report: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("cannot sync report: {error}"))?;
        fs::rename(&temporary_path, self.report_path())
            .map_err(|error| format!("cannot replace report: {error}"))?;
        File::open(&self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("cannot sync report directory: {error}"))
    }
}

fn render_report(report: &AuditReport, directory: &Path) -> Result<String, String> {
    let mut output = format!(
        "SimpleSecurity report {}\nStatus: {:?}\nProfile: {}\nStarted (Unix ms): {}\n",
        safe_text(&report.id),
        report.status,
        safe_text(&report.profile),
        report.started_at_unix_ms
    );
    if let Some(duration) = report.duration_ms {
        output.push_str(&format!("Duration: {duration} ms\n"));
    }
    if !report.scope.is_empty() {
        output.push_str("Scope:\n");
        for path in &report.scope {
            output.push_str(&format!("  {}\n", safe_text(path)));
        }
    }
    output.push_str(&format!(
        "Summary: threats={}, warnings={}, errors={}, completed={}, skipped={}, interrupted={}\n",
        report.summary.threats,
        report.summary.warnings,
        report.summary.errors,
        report.summary.completed,
        report.summary.skipped,
        report.summary.interrupted
    ));
    for check in &report.checks {
        output.push_str(&format!("\n{}: {:?}", safe_text(&check.name), check.status));
        if let Some(duration) = check.duration_ms {
            output.push_str(&format!(" ({duration} ms)"));
        }
        output.push('\n');
        if let Some(error) = &check.error {
            output.push_str(&format!("  Error: {}\n", safe_text(error)));
        }
        if let Some(note) = &check.note {
            output.push_str(&format!("  Note: {}\n", safe_text(note)));
        }
        for finding in &check.findings {
            output.push_str(&format!(
                "  {:?}: {}\n",
                finding.severity,
                safe_text(&finding.message)
            ));
        }
        append_artifact(
            &mut output,
            directory,
            "stdout",
            check.stdout_file.as_deref(),
        )?;
        append_artifact(
            &mut output,
            directory,
            "stderr",
            check.stderr_file.as_deref(),
        )?;
        for process in &check.processes {
            if process.name == "clamav-private-daemon" {
                append_artifact(
                    &mut output,
                    directory,
                    "private daemon stdout",
                    Some(&process.stdout_file),
                )?;
                append_artifact(
                    &mut output,
                    directory,
                    "private daemon stderr",
                    Some(&process.stderr_file),
                )?;
            }
        }
    }
    Ok(output)
}

fn append_artifact(
    output: &mut String,
    directory: &Path,
    label: &str,
    filename: Option<&str>,
) -> Result<(), String> {
    let Some(filename) = filename else {
        return Ok(());
    };
    let relative = Path::new(filename);
    if relative.components().count() != 1
        || !matches!(relative.components().next(), Some(Component::Normal(_)))
    {
        return Err(format!("invalid artifact path in report: {filename}"));
    }
    let path = directory.join(relative);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| format!("cannot inspect report artifact {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("invalid report artifact: {}", path.display()));
    }
    let bytes = fs::read(&path)
        .map_err(|error| format!("cannot read report artifact {}: {error}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    if !text.is_empty() {
        output.push_str(&format!("  {label}:\n"));
        for line in text.lines() {
            output.push_str("    ");
            output.push_str(&safe_text(line));
            output.push('\n');
        }
    }
    Ok(())
}

fn safe_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => output.push('\n'),
            '\t' => output.push('\t'),
            character if character.is_control() => {
                let code = character as u32;
                if code <= 0xff {
                    output.push_str(&format!("\\x{code:02x}"));
                } else {
                    output.push_str(&format!("\\u{{{code:x}}}"));
                }
            }
            character => output.push(character),
        }
    }
    output
}

fn ensure_private_directory(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path)
        .map_err(|error| format!("cannot create report directory {}: {error}", path.display()))?;
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "cannot inspect report directory {}: {error}",
            path.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "report location is not a real directory: {}",
            path.display()
        ));
    }
    set_directory_permissions(path)
}

fn set_directory_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
            format!(
                "cannot set private permissions on {}: {error}",
                path.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = private_file(path, true)?;
    file.write_all(bytes)
        .map_err(|error| format!("cannot write report artifact {}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("cannot sync report artifact {}: {error}", path.display()))
}

fn private_file(path: &Path, create_new: bool) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    if create_new {
        options.create_new(true).truncate(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|error| format!("cannot create private file {}: {error}", path.display()))
}

fn report_id(now: SystemTime) -> String {
    let timestamp = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    let serial = NEXT_REPORT_ID.fetch_add(1, Ordering::Relaxed);
    format!("{timestamp}-{}-{serial}", process::id())
}

fn unix_ms(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis()
}
