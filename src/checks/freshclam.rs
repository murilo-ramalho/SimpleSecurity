use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use simplesecurity::{
    report::{Finding, FindingSeverity},
    runner::{CommandSpec, Privilege},
};

pub const STALE_AFTER: Duration = Duration::from_secs(48 * 60 * 60);

#[derive(Clone, Debug)]
pub struct SignatureStatus {
    pub scope: String,
    pub findings: Vec<Finding>,
}

pub fn version_command(program: PathBuf) -> CommandSpec {
    CommandSpec::new("freshclam", program).args(["--version"])
}

pub fn update_command(program: PathBuf, interactive: bool) -> CommandSpec {
    let privilege = if interactive {
        Privilege::Required
    } else {
        Privilege::RequiredNonInteractive
    };
    let command = CommandSpec::new("freshclam-update", program).privileged(privilege);
    if interactive {
        command.interactive_io()
    } else {
        command
    }
}

pub fn inspect_signature_directory(directory: &Path, now: SystemTime) -> SignatureStatus {
    let mut findings = Vec::new();
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            return SignatureStatus {
                scope: format!("Local ClamAV signatures in {}", directory.display()),
                findings: vec![Finding::new(
                    FindingSeverity::Warning,
                    format!(
                        "Cannot inspect signature directory {}: {error}",
                        directory.display()
                    ),
                )],
            };
        }
    };

    let mut database_count = 0usize;
    let mut oldest: Option<(PathBuf, Duration)> = None;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                findings.push(Finding::new(
                    FindingSeverity::Warning,
                    format!("Could not read a signature directory entry: {error}"),
                ));
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                findings.push(Finding::new(
                    FindingSeverity::Warning,
                    format!(
                        "Could not inspect signature file {}: {error}",
                        entry.path().display()
                    ),
                ));
                continue;
            }
        };
        if !file_type.is_file()
            || !matches!(
                entry
                    .path()
                    .extension()
                    .and_then(|extension| extension.to_str()),
                Some("cvd" | "cld")
            )
        {
            continue;
        }

        database_count += 1;
        let modified = match entry.metadata().and_then(|metadata| metadata.modified()) {
            Ok(modified) => modified,
            Err(error) => {
                findings.push(Finding::new(
                    FindingSeverity::Warning,
                    format!(
                        "Could not read signature database timestamp for {}: {error}",
                        entry.path().display()
                    ),
                ));
                continue;
            }
        };
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if oldest
            .as_ref()
            .is_none_or(|(_, oldest_age)| age > *oldest_age)
        {
            oldest = Some((entry.path(), age));
        }
    }

    let scope = match (&oldest, database_count) {
        (Some((file, age)), count) => format!(
            "Local ClamAV signatures in {}: {count} database files, oldest {} is {} hours old",
            directory.display(),
            file.file_name().unwrap_or_default().to_string_lossy(),
            age.as_secs() / 3600
        ),
        _ => format!(
            "Local ClamAV signatures in {}: no database files found",
            directory.display()
        ),
    };

    if database_count == 0 {
        findings.push(Finding::new(
            FindingSeverity::Warning,
            "No local ClamAV signature database files (.cvd or .cld) were found; signature freshness is unknown.",
        ));
    } else if oldest.as_ref().is_some_and(|(_, age)| *age > STALE_AFTER) {
        findings.push(Finding::new(
            FindingSeverity::Warning,
            "At least one local ClamAV signature database file is older than 48 hours; this does not establish whether a newer database is available.",
        ));
    }

    SignatureStatus { scope, findings }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{Duration, SystemTime},
    };

    fn temp_directory() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "simplesecurity-signatures-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn version_query_is_read_only_and_does_not_request_privileges() {
        let command = version_command(PathBuf::from("/usr/bin/freshclam"));

        assert_eq!(command.name, "freshclam");
        assert_eq!(command.program, PathBuf::from("/usr/bin/freshclam"));
        assert_eq!(command.args, ["--version"]);
        assert_eq!(command.privilege, simplesecurity::runner::Privilege::None);
    }

    #[test]
    fn explicit_update_uses_native_config_one_shot_mode_and_required_privilege() {
        let command = update_command(PathBuf::from("/usr/bin/freshclam"), true);

        assert_eq!(command.name, "freshclam-update");
        assert_eq!(command.program, PathBuf::from("/usr/bin/freshclam"));
        assert!(command.args.is_empty());
        assert_eq!(command.privilege, Privilege::Required);
        assert!(command.interactive_io);
    }

    #[test]
    fn noninteractive_update_never_prompts_for_privilege() {
        let command = update_command(PathBuf::from("/usr/bin/freshclam"), false);

        assert_eq!(command.privilege, Privilege::RequiredNonInteractive);
        assert!(!command.interactive_io);
    }

    #[test]
    fn recent_cvd_and_cld_files_are_counted_and_other_files_are_ignored() {
        let directory = temp_directory();
        fs::write(directory.join("main.cvd"), b"test").unwrap();
        fs::write(directory.join("daily.cld"), b"test").unwrap();
        fs::write(directory.join("notes.txt"), b"not a database").unwrap();
        let status = inspect_signature_directory(&directory, SystemTime::now());

        assert!(status.scope.contains("2 database files"));
        assert!(status.findings.is_empty());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn missing_directory_and_missing_databases_are_warnings() {
        let directory = temp_directory();
        let missing = directory.join("missing");
        let missing_directory = inspect_signature_directory(&missing, SystemTime::now());
        assert_eq!(missing_directory.findings.len(), 1);

        let empty = inspect_signature_directory(&directory, SystemTime::now());
        assert_eq!(empty.findings.len(), 1);
        assert!(empty.findings[0].message.contains("No local"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn signature_database_older_than_48_hours_is_a_warning() {
        let directory = temp_directory();
        let signature = directory.join("main.cvd");
        fs::write(&signature, b"test").unwrap();
        let modified = fs::metadata(&signature).unwrap().modified().unwrap();
        let now = modified + STALE_AFTER + Duration::from_secs(1);

        let status = inspect_signature_directory(&directory, now);

        assert_eq!(status.findings.len(), 1);
        assert_eq!(status.findings[0].severity, FindingSeverity::Warning);
        fs::remove_dir_all(directory).unwrap();
    }
}
