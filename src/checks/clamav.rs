use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use simplesecurity::{
    report::{Finding, FindingSeverity, OutputArtifacts},
    runner::{CommandSpec, Privilege, TaskResult, TaskStatus},
};

static NEXT_FILE_LIST_ID: AtomicU64 = AtomicU64::new(0);

pub struct ScanInput {
    pub file_list: PathBuf,
    pub file_count: usize,
    pub findings: Vec<Finding>,
    _temporary_file: TemporaryFile,
}

pub struct WorkerFileList {
    pub file_list: PathBuf,
    _temporary_file: TemporaryFile,
}

struct TemporaryFile(PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl ScanInput {
    pub fn create(paths: &[PathBuf], excluded: &[PathBuf]) -> Result<Self, String> {
        let mountinfo = File::open("/proc/self/mountinfo")
            .map_err(|error| format!("cannot read mount table safely: {error}"))?;
        let mounts = parse_mount_points(BufReader::new(mountinfo))?;
        Self::create_with(paths, excluded, &mounts, &std::env::temp_dir())
    }

    pub fn worker_lists(&self, requested_threads: usize) -> Result<Vec<WorkerFileList>, String> {
        if requested_threads == 0 {
            return Err("ClamAV worker count must be greater than zero".into());
        }
        let count = worker_count(self.file_count, requested_threads);
        if count == 0 {
            return Ok(Vec::new());
        }
        let directory = self
            .file_list
            .parent()
            .ok_or_else(|| "ClamAV file list has no parent directory".to_owned())?;
        let mut temporary_files = Vec::with_capacity(count);
        let mut writers = Vec::with_capacity(count);
        for _ in 0..count {
            let (file, temporary_file) = create_private_file(directory)?;
            temporary_files.push(temporary_file);
            writers.push(std::io::BufWriter::new(file));
        }

        let source = File::open(&self.file_list)
            .map_err(|error| format!("cannot read ClamAV file list: {error}"))?;
        let mut source = BufReader::new(source);
        let mut line = Vec::new();
        let mut index = 0;
        loop {
            line.clear();
            if source
                .read_until(b'\n', &mut line)
                .map_err(|error| format!("cannot split ClamAV file list: {error}"))?
                == 0
            {
                break;
            }
            writers[index % count]
                .write_all(&line)
                .map_err(|error| format!("cannot write ClamAV worker file list: {error}"))?;
            index += 1;
        }
        for writer in &mut writers {
            writer
                .flush()
                .map_err(|error| format!("cannot flush ClamAV worker file list: {error}"))?;
        }

        Ok(temporary_files
            .into_iter()
            .map(|temporary_file| WorkerFileList {
                file_list: temporary_file.0.clone(),
                _temporary_file: temporary_file,
            })
            .collect())
    }

    fn create_with(
        paths: &[PathBuf],
        excluded: &[PathBuf],
        mount_points: &[PathBuf],
        temp_dir: &Path,
    ) -> Result<Self, String> {
        let (file, temporary_file) = create_private_file(temp_dir)?;
        let mut output = std::io::BufWriter::new(file);
        let exclusions = excluded
            .iter()
            .map(|path| fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
            .collect::<Vec<_>>();
        let mounts = mount_points
            .iter()
            .map(|path| fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
            .collect::<HashSet<_>>();
        let mut findings = Vec::new();
        let mut seen = HashSet::new();
        let mut file_count = 0;

        for requested_path in paths {
            match fs::symlink_metadata(requested_path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    findings.push(Finding::new(
                        FindingSeverity::Error,
                        format!(
                            "Skipped symbolic-link scan root {}.",
                            requested_path.display()
                        ),
                    ));
                    continue;
                }
                Ok(_) => {}
                Err(error) => {
                    findings.push(Finding::new(
                        FindingSeverity::Error,
                        format!(
                            "Cannot inspect scan root {}: {error}",
                            requested_path.display()
                        ),
                    ));
                    continue;
                }
            };
            let root = match fs::canonicalize(requested_path) {
                Ok(path) => path,
                Err(error) => {
                    findings.push(Finding::new(
                        FindingSeverity::Error,
                        format!(
                            "Cannot resolve scan root {}: {error}",
                            requested_path.display()
                        ),
                    ));
                    continue;
                }
            };
            let root_metadata = fs::metadata(&root).map_err(|error| {
                format!(
                    "cannot inspect resolved scan root {}: {error}",
                    root.display()
                )
            })?;
            if !root_metadata.is_dir() {
                findings.push(Finding::new(
                    FindingSeverity::Error,
                    format!("Scan root is not a directory: {}", root.display()),
                ));
                continue;
            }
            enumerate_directory(
                &root,
                &root,
                root_metadata.dev(),
                &mounts,
                &exclusions,
                &mut output,
                &mut seen,
                &mut file_count,
                &mut findings,
            );
        }

        output
            .flush()
            .map_err(|error| format!("cannot flush ClamAV file list: {error}"))?;
        Ok(Self {
            file_list: temporary_file.0.clone(),
            file_count,
            findings,
            _temporary_file: temporary_file,
        })
    }
}

fn create_private_file(temp_dir: &Path) -> Result<(File, TemporaryFile), String> {
    for _ in 0..32 {
        let id = NEXT_FILE_LIST_ID.fetch_add(1, Ordering::Relaxed);
        let path = temp_dir.join(format!(
            "simplesecurity-clamav-{}-{id}.list",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((file, TemporaryFile(path))),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create private ClamAV file list {}: {error}",
                    path.display()
                ));
            }
        }
    }
    Err("cannot allocate a unique private ClamAV file list".into())
}

#[allow(clippy::too_many_arguments)]
fn enumerate_directory(
    path: &Path,
    root: &Path,
    root_device: u64,
    mounts: &HashSet<PathBuf>,
    exclusions: &[PathBuf],
    output: &mut impl Write,
    seen: &mut HashSet<PathBuf>,
    file_count: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if exclusions
        .iter()
        .any(|excluded| path == excluded || path.starts_with(excluded))
    {
        return;
    }

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            findings.push(Finding::new(
                FindingSeverity::Error,
                format!("Cannot inspect ClamAV path {}: {error}", path.display()),
            ));
            return;
        }
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    if metadata.is_dir() {
        if path != root && (metadata.dev() != root_device || mounts.contains(path)) {
            return;
        }
        let entries = match fs::read_dir(path) {
            Ok(entries) => entries,
            Err(error) => {
                findings.push(Finding::new(
                    FindingSeverity::Error,
                    format!(
                        "Cannot enumerate ClamAV directory {}: {error}",
                        path.display()
                    ),
                ));
                return;
            }
        };
        for entry in entries {
            match entry {
                Ok(entry) => enumerate_directory(
                    &entry.path(),
                    root,
                    root_device,
                    mounts,
                    exclusions,
                    output,
                    seen,
                    file_count,
                    findings,
                ),
                Err(error) => findings.push(Finding::new(
                    FindingSeverity::Error,
                    format!(
                        "Cannot read a ClamAV directory entry under {}: {error}",
                        path.display()
                    ),
                )),
            }
        }
    } else if metadata.is_file() {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&b'\n') {
            findings.push(Finding::new(
                FindingSeverity::Error,
                format!("Skipped file whose name cannot be represented safely in a line-based ClamAV file list: {}", path.display()),
            ));
            return;
        }
        if seen.insert(path.to_path_buf()) {
            if let Err(error) = output
                .write_all(bytes)
                .and_then(|()| output.write_all(b"\n"))
            {
                findings.push(Finding::new(
                    FindingSeverity::Error,
                    format!(
                        "Cannot write ClamAV file list for {}: {error}",
                        path.display()
                    ),
                ));
                return;
            }
            *file_count += 1;
        }
    }
}

fn parse_mount_points(reader: impl BufRead) -> Result<Vec<PathBuf>, String> {
    let mut mounts = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|error| format!("cannot read mount table: {error}"))?;
        let left = line
            .split_once(" - ")
            .map(|(left, _)| left)
            .ok_or_else(|| "mount table has an invalid entry".to_owned())?;
        let mount_point = left
            .split_whitespace()
            .nth(4)
            .ok_or_else(|| "mount table entry has no mount point".to_owned())?;
        mounts.push(PathBuf::from(std::ffi::OsString::from_vec(
            decode_mount_field(mount_point.as_bytes())?,
        )));
    }
    Ok(mounts)
}

fn decode_mount_field(value: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut index = 0;
    while index < value.len() {
        if value[index] == b'\\' {
            if index + 3 >= value.len()
                || !value[index + 1..=index + 3]
                    .iter()
                    .all(|byte| (b'0'..=b'7').contains(byte))
            {
                return Err("mount table contains an invalid escaped path".into());
            }
            let byte =
                (value[index + 1] - b'0') * 64 + (value[index + 2] - b'0') * 8 + value[index + 3]
                    - b'0';
            decoded.push(byte);
            index += 4;
        } else {
            decoded.push(value[index]);
            index += 1;
        }
    }
    Ok(decoded)
}

pub fn worker_count(file_count: usize, requested_threads: usize) -> usize {
    file_count
        .min(requested_threads)
        .min(crate::config::MAX_CLAMAV_THREADS)
}

pub fn scan_command(program: PathBuf, file_list: &Path, worker_index: usize) -> CommandSpec {
    CommandSpec::new(format!("clamav-worker-{worker_index:03}"), program)
        .args(["--fdpass", "--infected", "--file-list"])
        .args([file_list.as_os_str()])
        .privileged(Privilege::RequiredNonInteractive)
}

pub fn privilege_preflight_command() -> CommandSpec {
    CommandSpec::new("clamav-privilege-check", "/usr/bin/sudo")
        .args(["-v"])
        .interactive_io()
}

pub fn daemon_lifecycle(systemctl: PathBuf) -> simplesecurity::report::DaemonLifecycle {
    let service = "clamav-daemon.service";
    simplesecurity::report::DaemonLifecycle {
        inspect: CommandSpec::new("clamav-daemon-state", systemctl)
            .args(["show", "--property=ActiveState", "--value", service])
            .timeout(Duration::from_secs(10)),
        is_active: daemon_is_active,
        private: crate::dependencies::find_executable("clamd", std::ffi::OsStr::new("/usr/bin"))
            .map(|program| simplesecurity::private_clamd::PrivateClamdSpec {
                program,
                native_config: PathBuf::from("/etc/clamav/clamd.conf"),
                temp_base: std::env::temp_dir(),
                timeout: Duration::from_secs(120),
            }),
    }
}

pub fn daemon_is_active(result: &TaskResult) -> Option<bool> {
    if result.status != TaskStatus::Completed || result.exit_code != Some(0) {
        return None;
    }
    match String::from_utf8_lossy(&result.stdout).trim() {
        "active" => Some(true),
        "inactive" | "failed" => Some(false),
        _ => None,
    }
}

pub fn paths_for_profile(configured: &[PathBuf], full: bool) -> Vec<PathBuf> {
    let mut paths = configured.to_vec();
    if full {
        for path in ["/home", "/root", "/tmp", "/var/tmp"] {
            let path = PathBuf::from(path);
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    paths
}

pub fn aggregate_scan_results(results: &[TaskResult]) -> TaskResult {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for result in results {
        write_scan_header(&mut stdout, result).expect("writing to a byte vector");
        write_scan_header(&mut stderr, result).expect("writing to a byte vector");
        if result.name == "clamav-private-daemon" {
            write_daemon_notice(&mut stdout, &mut stderr).expect("writing to byte vectors");
        } else {
            stdout.extend_from_slice(&result.stdout);
            stderr.extend_from_slice(&result.stderr);
            if !result.stdout.ends_with(b"\n") {
                stdout.push(b'\n');
            }
            if !result.stderr.ends_with(b"\n") {
                stderr.push(b'\n');
            }
        }
    }
    let detection_flags = results.iter().map(worker_has_detection).collect::<Vec<_>>();
    let mut result = scan_result(results, &detection_flags);
    result.stdout = stdout;
    result.stderr = stderr;
    result
}

pub fn aggregate_scan_output(
    results: &[TaskResult],
    artifacts: &[OutputArtifacts],
    stdout: &mut File,
    stderr: &mut File,
) -> Result<TaskResult, String> {
    let mut detection_flags = Vec::with_capacity(results.len());
    for (result, paths) in results.iter().zip(artifacts) {
        write_scan_header(stdout, result)
            .and_then(|_| write_scan_header(stderr, result))
            .map_err(|error| format!("cannot write ClamAV aggregate header: {error}"))?;
        if result.name == "clamav-private-daemon" {
            write_daemon_notice(stdout, stderr)
                .map_err(|error| format!("cannot write ClamAV daemon notice: {error}"))?;
            detection_flags.push(false);
            continue;
        }
        copy_scan_output(&paths.stdout, stdout)?;
        copy_scan_output(&paths.stderr, stderr)?;

        let mut detected = false;
        if result.name.starts_with("clamav-worker-") {
            for path in [&paths.stdout, &paths.stderr] {
                super::read_output_lines(path, false, |line| {
                    detected |= line.has_clamav_detection();
                })?;
            }
        }
        detection_flags.push(detected);
    }
    Ok(scan_result(results, &detection_flags))
}

fn copy_scan_output(path: &Path, output: &mut File) -> Result<(), String> {
    let mut copy = || -> io::Result<()> {
        let mut file = File::open(path)?;
        let mut end = [0];
        if file.metadata()?.len() != 0 {
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut end)?;
            file.rewind()?;
        }
        io::copy(&mut file, output)?;
        if end != *b"\n" {
            output.write_all(b"\n")?;
        }
        Ok(())
    };
    copy().map_err(|error| format!("cannot aggregate ClamAV output {}: {error}", path.display()))
}

fn write_scan_header(output: &mut impl Write, result: &TaskResult) -> io::Result<()> {
    writeln!(
        output,
        "=== {} pid={:?} status={:?} duration_ms={} exit_code={:?} ===",
        result.name,
        result.pid,
        result.status,
        result.duration.as_millis(),
        result.exit_code
    )
}

fn write_daemon_notice(stdout: &mut impl Write, stderr: &mut impl Write) -> io::Result<()> {
    stdout.write_all(b"Daemon output is stored in its subprocess artifact.\n")?;
    stderr.write_all(b"Daemon errors are stored in its subprocess artifact.\n")
}

fn scan_result(results: &[TaskResult], detections: &[bool]) -> TaskResult {
    let has_detection = detections.contains(&true);
    let errors = results
        .iter()
        .filter_map(|result| {
            result
                .error
                .as_ref()
                .map(|error| format!("{}: {error}", result.name))
        })
        .collect::<Vec<_>>();
    let incomplete_failure = results.iter().zip(detections).any(|(result, detected)| {
        result.status != TaskStatus::Completed
            && !(result.status == TaskStatus::Failed && result.exit_code == Some(1) && *detected)
    });
    let status = if results
        .iter()
        .any(|result| result.status == TaskStatus::Interrupted)
    {
        TaskStatus::Interrupted
    } else if results
        .iter()
        .any(|result| result.status == TaskStatus::TimedOut)
    {
        TaskStatus::TimedOut
    } else if incomplete_failure
        || results
            .iter()
            .any(|result| result.status == TaskStatus::Error)
    {
        TaskStatus::Error
    } else if has_detection {
        TaskStatus::Failed
    } else if results
        .iter()
        .all(|result| result.status == TaskStatus::Completed)
    {
        TaskStatus::Completed
    } else {
        TaskStatus::Failed
    };
    let exit_code = if incomplete_failure {
        Some(2)
    } else if has_detection {
        Some(1)
    } else if status == TaskStatus::Completed {
        Some(0)
    } else {
        results.iter().find_map(|result| result.exit_code)
    };

    TaskResult {
        name: "clamav".into(),
        status,
        pid: results.iter().find_map(|result| result.pid),
        exit_code,
        duration: results
            .iter()
            .filter(|result| !result.name.starts_with("clamav-worker-"))
            .map(|result| result.duration)
            .sum::<Duration>()
            + results
                .iter()
                .filter(|result| result.name.starts_with("clamav-worker-"))
                .map(|result| result.duration)
                .max()
                .unwrap_or_default(),
        stdout: Vec::new(),
        stderr: Vec::new(),
        error: (!errors.is_empty()).then(|| errors.join("; ")),
    }
}

fn worker_has_detection(result: &TaskResult) -> bool {
    if !result.name.starts_with("clamav-worker-") {
        return false;
    }
    [&result.stdout, &result.stderr].iter().any(|output| {
        String::from_utf8_lossy(output).lines().any(|line| {
            line.rsplit_once(": ")
                .is_some_and(|(_, verdict)| verdict.ends_with(" FOUND"))
        })
    })
}

pub fn classify_scan_output(
    paths: &OutputArtifacts,
    requested_threads: usize,
    worker_count: usize,
) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for path in [&paths.stdout, &paths.stderr] {
        super::read_output_lines(path, false, |line| {
            if line.has_clamav_detection() {
                if line.is_truncated() {
                    findings.push(Finding::new(
                        FindingSeverity::Threat,
                        "ClamAV reported a detection on an unusually long line; review the full captured output.",
                    ));
                } else if let Some(finding) = detection_finding(line.text()) {
                    findings.push(finding);
                }
            }
        })?;
    }
    findings.push(scan_concurrency_finding(requested_threads, worker_count));
    Ok(findings)
}

#[cfg(test)]
fn classify_scan_result(
    result: &TaskResult,
    requested_threads: usize,
    worker_count: usize,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for output in [&result.stdout, &result.stderr] {
        findings.extend(
            String::from_utf8_lossy(output)
                .lines()
                .filter_map(detection_finding),
        );
    }
    findings.push(scan_concurrency_finding(requested_threads, worker_count));
    findings
}

fn detection_finding(line: &str) -> Option<Finding> {
    let (path, verdict) = line.rsplit_once(": ")?;
    let signature = verdict.strip_suffix(" FOUND")?;
    Some(Finding::new(
        FindingSeverity::Threat,
        format!(
            "ClamAV reported signature {signature} in {path}; review the file manually. SimpleSecurity did not modify it."
        ),
    ))
}

fn scan_concurrency_finding(requested_threads: usize, worker_count: usize) -> Finding {
    Finding::new(
        FindingSeverity::Warning,
        format!(
            "ClamAV configured up to {worker_count} concurrent scanner processes from {requested_threads} requested threads; the daemon's MaxThreads may lower effective scan parallelism and is not changed."
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::clamav_config::private_daemon_config;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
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
                "simplesecurity-clamav-unit-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn recorded_parallel_scan_preserves_late_detections_and_complete_output() {
        use simplesecurity::{
            report::{CheckStatus, ParallelExecution, ReportStore},
            runner::{CancellationToken, Runner},
        };

        let temp = TestDir::new();
        let store = ReportStore::new(temp.path().join("state"));
        let mut report = store.create("default", vec![], ["clamav"]).unwrap();
        let commands = [CommandSpec::new("clamav", "/not-run")];
        let script = "head -c 65536 /dev/zero | tr '\\000' x; \
            printf ': LongSignature FOUND\\r\\n/tmp/clean: FOUND\\n'; \
            printf '/tmp/fixture: LateSignature FOUND' >&2; exit 1";
        let workers = [CommandSpec::new("clamav-worker-001", "/bin/sh").args(["-c", script])];
        let results = report
            .execute_sequence_streamed(
                &Runner::default(),
                &commands,
                &CancellationToken::new(),
                Some((
                    ParallelExecution {
                        check_name: "clamav",
                        commands: &workers,
                        max_parallel: 1,
                        preflight: None,
                        lifecycle: None,
                        aggregate: aggregate_scan_results,
                    },
                    aggregate_scan_output,
                )),
                |_, paths| classify_scan_output(paths, 1, 1),
            )
            .unwrap();

        assert!(results[0].stdout.is_empty() && results[0].stderr.is_empty());
        assert_eq!(results[0].exit_code, Some(1));
        let check = &report.report().checks[0];
        assert_eq!(check.status, CheckStatus::Completed);
        assert_eq!(report.report().summary.threats, 2);
        assert!(
            check
                .findings
                .iter()
                .any(|finding| finding.message.contains("LateSignature"))
        );
        let worker_stdout =
            fs::read(report.report_dir().join(&check.processes[0].stdout_file)).unwrap();
        let aggregate_stdout = fs::read(
            report
                .report_dir()
                .join(check.stdout_file.as_ref().unwrap()),
        )
        .unwrap();
        assert!(worker_stdout.starts_with(&vec![b'x'; 65536]));
        assert!(worker_stdout.ends_with(b": LongSignature FOUND\r\n/tmp/clean: FOUND\n"));
        assert!(aggregate_stdout.ends_with(&worker_stdout));
    }

    #[test]
    fn command_uses_read_only_fdpass_options_without_daemon_managed_multiscan() {
        let list = PathBuf::from("/tmp/a list;$(touch marker)");
        let command = scan_command(PathBuf::from("/usr/bin/clamdscan"), &list, 2);

        assert_eq!(command.name, "clamav-worker-002");
        assert_eq!(command.program, PathBuf::from("/usr/bin/clamdscan"));
        assert!(!command.args.iter().any(|arg| arg == "--multiscan"));
        assert!(command.args.iter().any(|arg| arg == "--fdpass"));
        assert!(command.args.iter().any(|arg| arg == "--infected"));
        assert!(command.args.iter().any(|arg| arg == "--file-list"));
        assert!(command.args.contains(&list.as_os_str().to_owned()));
        assert!(!command.args.iter().any(|arg| {
            arg.to_string_lossy().contains("--remove")
                || arg.to_string_lossy().starts_with("--move")
                || arg.to_string_lossy().starts_with("--copy")
        }));
        assert_eq!(command.privilege, Privilege::RequiredNonInteractive);
    }

    #[test]
    fn daemon_lifecycle_only_inspects_the_arch_service() {
        let lifecycle = daemon_lifecycle(PathBuf::from("/usr/bin/systemctl"));
        assert_eq!(
            lifecycle.inspect.program,
            PathBuf::from("/usr/bin/systemctl")
        );
        assert_eq!(
            lifecycle.inspect.args,
            [
                "show",
                "--property=ActiveState",
                "--value",
                "clamav-daemon.service"
            ]
        );
        assert_eq!(lifecycle.inspect.privilege, Privilege::None);
    }

    #[test]
    fn private_config_preserves_scan_settings_and_isolates_listener() {
        let config = private_daemon_config(
            "# existing\nDatabaseDirectory /var/lib/clamav\nMaxScanSize 200M\nLocalSocket /run/clamav/clamd.ctl\nTCPSocket 3310\nUser clamav\nLogFile /var/log/clamav.log\nTemporaryDirectory /tmp\nLogTime yes\n",
            Path::new("/tmp/private/clamd.sock"),
        )
        .unwrap();
        assert!(
            config
                .contents
                .contains("DatabaseDirectory /var/lib/clamav\n")
        );
        assert!(config.contents.contains("MaxScanSize 200M\n"));
        assert!(
            config
                .contents
                .contains("LocalSocket /tmp/private/clamd.sock\n")
        );
        assert!(config.contents.contains("LocalSocketMode 600\n"));
        assert!(
            config
                .contents
                .contains("TemporaryDirectory /tmp/private\n")
        );
        assert!(config.contents.contains("LogTime yes\n"));
        assert!(!config.contents.contains("TCPSocket"));
        assert!(!config.contents.contains("User clamav"));
        assert!(!config.contents.contains("LogFile /var/log/clamav.log"));
        assert_eq!(
            config.overridden,
            [
                "LocalSocket",
                "TCPSocket",
                "User",
                "LogFile",
                "TemporaryDirectory"
            ]
        );
    }

    #[test]
    fn private_config_rejects_external_hooks_and_unsafe_socket_paths() {
        assert!(
            private_daemon_config("VirusEvent /bin/anything\n", Path::new("/tmp/x.sock")).is_err()
        );
        assert!(private_daemon_config("Example\n", Path::new("/tmp/x.sock")).is_err());
        assert!(private_daemon_config("", Path::new("/tmp/a b.sock")).is_err());
        assert!(private_daemon_config("", Path::new("relative.sock")).is_err());
        assert!(
            private_daemon_config(
                "MaxScanSize 200M\rVirusEvent /bin/false\n",
                Path::new("/tmp/x.sock")
            )
            .is_err()
        );
        assert!(private_daemon_config("DatabaseDirectory\n", Path::new("/tmp/x.sock")).is_err());
        assert!(
            private_daemon_config("MaxScanSize 200M\0VirusEvent\n", Path::new("/tmp/x.sock"))
                .is_err()
        );
    }

    #[test]
    fn daemon_state_parser_distinguishes_active_inactive_and_unavailable() {
        assert_eq!(
            daemon_is_active(&result(b"active\n", b"", TaskStatus::Completed, 0)),
            Some(true)
        );
        assert_eq!(
            daemon_is_active(&result(b"inactive\n", b"", TaskStatus::Completed, 0)),
            Some(false)
        );
        assert_eq!(
            daemon_is_active(&result(b"failed\n", b"", TaskStatus::Completed, 0)),
            Some(false)
        );
        assert_eq!(
            daemon_is_active(&result(b"activating\n", b"", TaskStatus::Completed, 0)),
            None
        );
        assert_eq!(
            daemon_is_active(&result(b"", b"systemd unavailable", TaskStatus::Failed, 1)),
            None
        );
        assert_eq!(
            daemon_is_active(&result(b"unknown\n", b"", TaskStatus::Completed, 0)),
            None
        );
    }

    #[test]
    fn worker_lists_are_private_balanced_and_cleaned_up_with_the_scan_input() {
        let temp = TestDir::new();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        for index in 0..7 {
            fs::write(root.join(format!("file-{index}")), b"fixture").unwrap();
        }
        let (worker_paths, original_list) = {
            let input =
                ScanInput::create_with(std::slice::from_ref(&root), &[], &[], temp.path()).unwrap();
            let workers = input.worker_lists(3).unwrap();
            assert_eq!(workers.len(), 3);
            assert!(workers.iter().all(|worker| {
                fs::metadata(&worker.file_list)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777
                    == 0o600
            }));
            let mut assigned = Vec::new();
            let mut distribution = Vec::new();
            for worker in &workers {
                let lines = fs::read_to_string(&worker.file_list).unwrap();
                let entries = lines.lines().collect::<Vec<_>>();
                distribution.push(entries.len());
                assigned.extend(entries.into_iter().map(str::to_owned));
            }
            distribution.sort_unstable();
            assigned.sort_unstable();
            assert_eq!(distribution, [2, 2, 3]);
            assert_eq!(assigned.len(), 7);
            assert_eq!(
                assigned
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                7
            );
            let lists = workers
                .iter()
                .map(|worker| worker.file_list.clone())
                .collect::<Vec<_>>();
            (lists, input.file_list.clone())
        };

        assert!(!original_list.exists());
        for worker in &worker_paths {
            assert!(!worker.exists());
        }
    }

    #[test]
    fn worker_count_never_exceeds_requested_threads_or_file_count() {
        assert_eq!(worker_count(0, 8), 0);
        assert_eq!(worker_count(3, 8), 3);
        assert_eq!(worker_count(20, 4), 4);
        assert_eq!(worker_count(100, 100), 64);
    }

    #[test]
    fn interactive_scan_exposes_privilege_prompt() {
        let command = privilege_preflight_command();

        assert_eq!(command.program, PathBuf::from("/usr/bin/sudo"));
        assert_eq!(command.args, ["-v"]);
        assert!(command.interactive_io);
        assert_eq!(command.privilege, Privilege::None);
        let scan = scan_command(
            PathBuf::from("/usr/bin/clamdscan"),
            Path::new("/tmp/list"),
            1,
        );
        assert_eq!(scan.privilege, Privilege::RequiredNonInteractive);
    }

    #[test]
    fn inventory_applies_exclusions_mount_boundaries_symlinks_and_regular_files() {
        let temp = TestDir::new();
        let root = temp.path().join("root");
        let excluded = root.join("cache");
        let mounted = root.join("external-mount");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::create_dir_all(&excluded).unwrap();
        fs::create_dir_all(&mounted).unwrap();
        fs::write(root.join("clean.txt"), b"clean").unwrap();
        fs::write(root.join("nested/file.txt"), b"nested").unwrap();
        fs::write(excluded.join("skip.txt"), b"excluded").unwrap();
        fs::write(mounted.join("skip.txt"), b"mounted").unwrap();
        fs::write(root.join("pipe"), b"regular fixture").unwrap();
        std::os::unix::fs::symlink(root.join("clean.txt"), root.join("file-symlink")).unwrap();
        std::os::unix::fs::symlink(root.join("nested"), root.join("symlink")).unwrap();
        let input = ScanInput::create_with(
            std::slice::from_ref(&root),
            std::slice::from_ref(&excluded),
            std::slice::from_ref(&mounted),
            temp.path(),
        )
        .unwrap();
        let paths = fs::read_to_string(&input.file_list).unwrap();

        assert_eq!(input.file_count, 3);
        assert!(paths.contains("clean.txt"));
        assert!(paths.contains("nested/file.txt"));
        assert!(paths.contains("/pipe\n"));
        assert!(!paths.contains("skip.txt"));
        assert!(!paths.contains("symlink"));
        assert!(!paths.contains("file-symlink"));
        assert_eq!(
            fs::metadata(&input.file_list).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn missing_scan_roots_are_recorded_as_coverage_errors() {
        let temp = TestDir::new();
        let missing = temp.path().join("missing");
        let input =
            ScanInput::create_with(std::slice::from_ref(&missing), &[], &[], temp.path()).unwrap();

        assert_eq!(input.file_count, 0);
        assert_eq!(input.findings.len(), 1);
        assert_eq!(input.findings[0].severity, FindingSeverity::Error);
        assert!(
            input.findings[0]
                .message
                .contains("Cannot inspect scan root")
        );
    }

    #[test]
    fn temporary_file_list_is_removed_when_scan_input_is_dropped() {
        let temp = TestDir::new();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("one"), b"fixture").unwrap();
        let list = {
            let input =
                ScanInput::create_with(std::slice::from_ref(&root), &[], &[], temp.path()).unwrap();
            input.file_list.clone()
        };

        assert!(!list.exists());
    }

    #[test]
    fn mount_table_paths_decode_spaces_and_backslashes() {
        let input = b"31 25 0:28 / /mnt/test\\040drive rw,relatime - ext4 /dev/test rw\n";
        let mounts = parse_mount_points(BufReader::new(&input[..])).unwrap();

        assert_eq!(mounts, [PathBuf::from("/mnt/test drive")]);
        assert_eq!(decode_mount_field(b"/mnt/a\\134b").unwrap(), b"/mnt/a\\b");
    }

    #[test]
    fn full_profile_expands_paths_without_duplicates() {
        let configured = [PathBuf::from("/etc"), PathBuf::from("/home")];
        let paths = paths_for_profile(&configured, true);

        assert_eq!(
            paths
                .iter()
                .filter(|path| path.as_path() == Path::new("/home"))
                .count(),
            1
        );
        for extra in ["/root", "/tmp", "/var/tmp"] {
            assert!(paths.contains(&PathBuf::from(extra)));
        }
    }

    fn result(stdout: &[u8], stderr: &[u8], status: TaskStatus, exit_code: i32) -> TaskResult {
        TaskResult {
            name: "clamav".into(),
            status,
            pid: Some(123),
            exit_code: Some(exit_code),
            duration: Duration::from_millis(1),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            error: None,
        }
    }

    #[test]
    fn found_verdicts_are_threats_and_other_output_is_not_promoted() {
        let findings = classify_scan_result(
            &result(
                b"/tmp/eicar.com: Win.Test.EICAR FOUND\n",
                b"/tmp/unreadable: Access denied ERROR\n",
                TaskStatus::Failed,
                1,
            ),
            4,
            3,
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Threat
                && finding.message.contains("Win.Test.EICAR")
                && finding.message.contains("/tmp/eicar.com")
        }));
        assert!(findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Warning
                && finding.message.contains("MaxThreads")
                && finding.message.contains("3 concurrent scanner processes")
        }));
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.severity == FindingSeverity::Threat)
                .count(),
            1
        );
    }

    #[test]
    fn failed_or_clean_output_does_not_create_threat_findings() {
        let failure = classify_scan_result(
            &result(b"", b"Could not connect to clamd\n", TaskStatus::Failed, 2),
            4,
            4,
        );
        assert!(
            !failure
                .iter()
                .any(|finding| finding.severity == FindingSeverity::Threat)
        );

        let clean = classify_scan_result(
            &result(b"/tmp/clean: OK\n", b"", TaskStatus::Completed, 0),
            4,
            4,
        );
        assert!(
            !clean
                .iter()
                .any(|finding| finding.severity == FindingSeverity::Threat)
        );
    }

    #[test]
    fn daemon_log_does_not_create_or_duplicate_scanner_detections() {
        let mut daemon = result(b"/tmp/test: Fixture FOUND\n", b"", TaskStatus::Completed, 0);
        daemon.name = "clamav-private-daemon".into();
        let mut worker = result(b"/tmp/test: Fixture FOUND\n", b"", TaskStatus::Failed, 1);
        worker.name = "clamav-worker-001".into();
        let aggregate = aggregate_scan_results(&[worker.clone(), daemon.clone()]);
        assert_eq!(
            classify_scan_result(&aggregate, 1, 1)
                .iter()
                .filter(|finding| finding.severity == FindingSeverity::Threat)
                .count(),
            1
        );
        assert!(
            !String::from_utf8_lossy(&aggregate.stdout)
                .contains("/tmp/test: Fixture FOUND\n/tmp/test: Fixture FOUND")
        );

        worker.stdout = b"/tmp/test: OK\n".to_vec();
        worker.status = TaskStatus::Completed;
        worker.exit_code = Some(0);
        let aggregate = aggregate_scan_results(&[worker, daemon]);
        assert_eq!(aggregate.status, TaskStatus::Completed);
        assert!(
            !classify_scan_result(&aggregate, 1, 1)
                .iter()
                .any(|finding| finding.severity == FindingSeverity::Threat)
        );
    }

    #[test]
    fn aggregate_keeps_detections_when_another_worker_fails() {
        let detected = TaskResult {
            name: "clamav-worker-001".into(),
            status: TaskStatus::Failed,
            pid: Some(101),
            exit_code: Some(1),
            duration: Duration::from_millis(25),
            stdout: b"/tmp/eicar: Test.Signature FOUND\n".to_vec(),
            stderr: Vec::new(),
            error: None,
        };
        let failed = TaskResult {
            name: "clamav-worker-002".into(),
            status: TaskStatus::Failed,
            pid: Some(102),
            exit_code: Some(2),
            duration: Duration::from_millis(30),
            stdout: Vec::new(),
            stderr: b"cannot connect to clamd\n".to_vec(),
            error: None,
        };
        let aggregate = aggregate_scan_results(&[detected, failed]);

        assert_eq!(aggregate.status, TaskStatus::Error);
        assert_eq!(aggregate.exit_code, Some(2));
        let findings = classify_scan_result(&aggregate, 2, 2);
        assert!(findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Threat
                && finding.message.contains("Test.Signature")
        }));
    }
}
