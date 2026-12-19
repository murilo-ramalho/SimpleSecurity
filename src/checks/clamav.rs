use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use simplesecurity::{
    report::{Finding, FindingSeverity},
    runner::{CommandSpec, Privilege, TaskResult, TaskStatus},
};

static NEXT_FILE_LIST_ID: AtomicU64 = AtomicU64::new(0);

pub struct ScanInput {
    pub file_list: PathBuf,
    pub file_count: usize,
    pub findings: Vec<Finding>,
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

pub fn scan_command(program: PathBuf, file_list: &Path, interactive: bool) -> CommandSpec {
    let privilege = if interactive {
        Privilege::Required
    } else {
        Privilege::RequiredNonInteractive
    };
    let mut command = CommandSpec::new("clamav", program)
        .args(["--multiscan", "--fdpass", "--infected", "--file-list"])
        .args([file_list.as_os_str()])
        .privileged(privilege);
    if interactive {
        command = command.interactive_io();
    }
    command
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

pub fn classify_scan_result(result: &TaskResult, requested_threads: usize) -> Vec<Finding> {
    let mut findings = Vec::new();
    if matches!(result.status, TaskStatus::Completed | TaskStatus::Failed)
        && result.exit_code == Some(1)
    {
        for output in [&result.stdout, &result.stderr] {
            for line in String::from_utf8_lossy(output).lines() {
                let Some((path, verdict)) = line.rsplit_once(": ") else {
                    continue;
                };
                let Some(signature) = verdict.strip_suffix(" FOUND") else {
                    continue;
                };
                findings.push(Finding::new(
                    FindingSeverity::Threat,
                    format!(
                        "ClamAV reported signature {signature} in {path}; review the file manually. SimpleSecurity did not modify it."
                    ),
                ));
            }
        }
    }
    if matches!(result.status, TaskStatus::Completed | TaskStatus::Failed) {
        findings.push(Finding::new(
            FindingSeverity::Warning,
            format!(
                "clamav.threads requests {requested_threads} concurrent scans, but clamdscan delegates workers to the existing daemon's MaxThreads setting; the effective limit is unknown and is not changed."
            ),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn command_uses_only_supported_read_only_fdpass_multiscan_options() {
        let list = PathBuf::from("/tmp/a list;$(touch marker)");
        let command = scan_command(PathBuf::from("/usr/bin/clamdscan"), &list, false);

        assert_eq!(command.name, "clamav");
        assert_eq!(command.program, PathBuf::from("/usr/bin/clamdscan"));
        assert!(command.args.iter().any(|arg| arg == "--multiscan"));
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
    fn interactive_scan_exposes_privilege_prompt() {
        let command = scan_command(
            PathBuf::from("/usr/bin/clamdscan"),
            Path::new("/tmp/list"),
            true,
        );

        assert!(command.interactive_io);
        assert_eq!(command.privilege, Privilege::Required);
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
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Threat
                && finding.message.contains("Win.Test.EICAR")
                && finding.message.contains("/tmp/eicar.com")
        }));
        assert!(findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Warning && finding.message.contains("MaxThreads")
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
        );
        assert!(
            !failure
                .iter()
                .any(|finding| finding.severity == FindingSeverity::Threat)
        );

        let clean = classify_scan_result(
            &result(b"/tmp/clean: OK\n", b"", TaskStatus::Completed, 0),
            4,
        );
        assert!(
            !clean
                .iter()
                .any(|finding| finding.severity == FindingSeverity::Threat)
        );
    }
}
