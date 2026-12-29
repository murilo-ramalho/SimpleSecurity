use std::path::PathBuf;

use simplesecurity::{
    report::{Finding, FindingSeverity, OutputArtifacts},
    runner::{CommandSpec, Privilege, TaskResult, TaskStatus},
};

pub fn check_command(program: PathBuf, interactive: bool) -> CommandSpec {
    let privilege = if interactive {
        Privilege::Required
    } else {
        Privilege::RequiredNonInteractive
    };
    CommandSpec::new("rkhunter", program)
        .args([
            "--check",
            "--skip-keypress",
            "--nocolors",
            "--nolog",
            "--no-mail-on-warning",
            "--lang",
            "en",
        ])
        .privileged(privilege)
}

pub fn classify_output(
    result: &TaskResult,
    paths: &OutputArtifacts,
) -> Result<Vec<Finding>, String> {
    if !matches!(result.status, TaskStatus::Completed | TaskStatus::Failed) {
        return Ok(Vec::new());
    }

    let mut warned = false;
    for path in [&paths.stdout, &paths.stderr] {
        super::read_output_lines(path, true, |line| {
            let text = line.text();
            warned |= text
                .as_bytes()
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"warning:"))
                || line.tail().rsplit_once('[').is_some_and(|(_, status)| {
                    status
                        .trim_end()
                        .strip_suffix(']')
                        .is_some_and(|status| status.trim().eq_ignore_ascii_case("warning"))
                });
        })?;
    }
    Ok(warned
        .then(|| {
            Finding::new(
                FindingSeverity::Warning,
                "Rkhunter reported warnings; review the captured output.",
            )
        })
        .into_iter()
        .collect())
}

#[cfg(test)]
#[path = "rkhunter_tests.rs"]
mod tests;
