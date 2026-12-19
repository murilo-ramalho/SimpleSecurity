use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "simplesecurity-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
    fn config(&self) -> PathBuf {
        self.0.join("config.toml")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_security"))
        .args(args)
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}
fn error(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn config_init_creates_example_and_does_not_overwrite_existing_file() {
    let temp = TestDir::new();
    let config = temp.config();
    let path = config.to_str().unwrap();
    let first = invoke(&["--config", path, "--config-init"]);
    assert!(first.status.success(), "{}", error(&first));
    let contents = fs::read_to_string(&config).unwrap();
    assert!(contents.contains("[general]"));
    assert!(contents.contains("[tools]"));
    let check = invoke(&["--config", path, "--config-check"]);
    assert!(check.status.success(), "{}", error(&check));

    let second = invoke(&["--config", path, "--config-init"]);
    assert_eq!(second.status.code(), Some(2));
    assert_eq!(fs::read_to_string(config).unwrap(), contents);
}

#[test]
fn config_show_displays_defaults_when_config_file_is_missing() {
    let temp = TestDir::new();
    let output = invoke(&["--config", temp.config().to_str().unwrap(), "--config-show"]);
    assert!(output.status.success(), "{}", error(&output));
    let shown = text(&output);
    assert!(shown.contains("profile = default"));
    assert!(shown.contains("clamav = true"));
    assert!(shown.contains("threads = 4"));
    assert!(shown.contains("signature_directory = \"/var/lib/clamav\""));
}

#[test]
fn signature_directory_can_be_customized_but_must_be_absolute() {
    let temp = TestDir::new();
    fs::write(
        temp.config(),
        "[clamav]\nsignature_directory = '/tmp/isolated-signatures'\n",
    )
    .unwrap();
    let shown = invoke(&["--config", temp.config().to_str().unwrap(), "--config-show"]);
    assert!(shown.status.success(), "{}", error(&shown));
    assert!(text(&shown).contains("/tmp/isolated-signatures"));

    fs::write(
        temp.config(),
        "[clamav]\nsignature_directory = 'relative/signatures'\n",
    )
    .unwrap();
    let invalid = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--config-check",
    ]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(error(&invalid).contains("signature_directory must be absolute"));
}

#[test]
fn clamav_scan_and_exclusion_paths_must_be_absolute() {
    let temp = TestDir::new();
    for contents in [
        "[clamav]\npaths = ['relative/path']\n",
        "[clamav]\nexclude = ['relative/exclusion']\n",
    ] {
        fs::write(temp.config(), contents).unwrap();
        let invalid = invoke(&[
            "--config",
            temp.config().to_str().unwrap(),
            "--config-check",
        ]);
        assert_eq!(invalid.status.code(), Some(2));
        assert!(error(&invalid).contains("clamav path settings must be absolute"));
    }
}

#[test]
fn config_file_overrides_defaults_and_cli_overrides_config() {
    let temp = TestDir::new();
    fs::write(
        temp.config(),
        "[general]\nprofile = 'network'\n\n[clamav]\nthreads = 2\n\n[tools]\nclamav = false\n",
    )
    .unwrap();
    let output = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--threads",
        "6",
        "--plan",
    ]);
    assert!(output.status.success(), "{}", error(&output));
    let plan = text(&output);
    assert!(plan.contains("profile = network"));
    assert!(plan.contains("threads = 6"));
    assert!(!plan.contains("  clamav\n"));
}

#[test]
fn network_profile_selects_only_network_tools_by_default() {
    let temp = TestDir::new();
    let output = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--network",
        "--plan",
    ]);
    assert!(output.status.success(), "{}", error(&output));
    let plan = text(&output);
    assert!(plan.contains("profile = network"));
    assert!(plan.contains("  ufw\n"));
    assert!(plan.contains("  opensnitch\n"));
    assert!(plan.contains("  systemctl\n"));
    assert!(!plan.contains("  clamav\n"));
    assert!(!plan.contains("paths:"));
}

#[test]
fn network_profile_respects_tools_disabled_in_user_config() {
    let temp = TestDir::new();
    fs::write(temp.config(), "[tools]\nufw = false\n").unwrap();
    let output = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--network",
        "--plan",
    ]);
    assert!(output.status.success(), "{}", error(&output));
    let plan = text(&output);
    assert!(!plan.contains("  ufw\n"));
    assert!(plan.contains("  opensnitch\n"));
}

#[test]
fn full_profile_expands_the_scan_paths() {
    let temp = TestDir::new();
    let output = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--full",
        "--plan",
    ]);
    assert!(output.status.success(), "{}", error(&output));
    let plan = text(&output);
    assert!(plan.contains("profile = full"));
    assert!(plan.contains("  /home\n"));
    assert!(plan.contains("  /root\n"));
    assert!(plan.contains("excluded paths:"));
}

#[test]
fn non_interactive_flag_overrides_user_configuration_in_plan() {
    let temp = TestDir::new();
    fs::write(temp.config(), "[general]\ninteractive = true\n").unwrap();
    let output = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--non-interactive",
        "--plan",
    ]);
    assert!(output.status.success(), "{}", error(&output));
    assert!(text(&output).contains("interactive = false"));
}

#[test]
fn selected_tools_override_enabled_tools_from_config() {
    let temp = TestDir::new();
    fs::write(
        temp.config(),
        "[general]\nprofile = 'default'\n\n[tools]\nclamav = false\nlynis = true\n",
    )
    .unwrap();
    let output = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--tool",
        "clamav",
        "--plan",
    ]);
    assert!(output.status.success(), "{}", error(&output));
    assert!(text(&output).contains("  clamav\n"));
    assert!(!text(&output).contains("  lynis\n"));
}

#[test]
fn repeated_paths_are_shown_in_resolved_plan() {
    let temp = TestDir::new();
    let one = temp.path().to_str().unwrap();
    let output = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--tool",
        "clamav",
        "--path",
        one,
        "--plan",
    ]);
    assert!(output.status.success(), "{}", error(&output));
    assert!(text(&output).contains(one));
}

#[test]
fn user_selected_path_must_exist_and_be_a_directory() {
    let temp = TestDir::new();
    let missing = temp.path().join("missing");
    let output = invoke(&["--path", missing.to_str().unwrap(), "--plan"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(error(&output).contains("path does not exist"));
}

#[test]
fn invalid_toml_and_unknown_configuration_keys_are_rejected() {
    let temp = TestDir::new();
    fs::write(temp.config(), "[general\n").unwrap();
    let invalid_toml = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--config-check",
    ]);
    assert_eq!(invalid_toml.status.code(), Some(2));
    assert!(error(&invalid_toml).contains("config"));

    fs::write(
        temp.config(),
        "[general]\nprofile='default'\nmisspelled=true\n",
    )
    .unwrap();
    let unknown = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--config-check",
    ]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(error(&unknown).contains("misspelled"));
}

#[test]
fn zero_threads_and_zero_journal_window_are_rejected_in_configuration() {
    let temp = TestDir::new();
    fs::write(temp.config(), "[clamav]\nthreads = 0\n").unwrap();
    let threads = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--config-check",
    ]);
    assert_eq!(threads.status.code(), Some(2));
    assert!(error(&threads).contains("threads must be greater than zero"));

    fs::write(temp.config(), "[clamav]\nthreads = 65\n").unwrap();
    let excessive_threads = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--config-check",
    ]);
    assert_eq!(excessive_threads.status.code(), Some(2));
    assert!(error(&excessive_threads).contains("cannot exceed 64"));

    fs::write(temp.config(), "[journalctl]\nsince_hours = 0\n").unwrap();
    let hours = invoke(&[
        "--config",
        temp.config().to_str().unwrap(),
        "--config-check",
    ]);
    assert_eq!(hours.status.code(), Some(2));
    assert!(error(&hours).contains("since_hours must be greater than zero"));
}

#[cfg(unix)]
#[test]
fn generated_config_has_private_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TestDir::new();
    let output = invoke(&["--config", temp.config().to_str().unwrap(), "--config-init"]);
    assert!(output.status.success(), "{}", error(&output));
    let mode = fs::metadata(temp.config()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn conflicting_profiles_and_zero_threads_are_rejected() {
    let conflict = invoke(&["--full", "--network", "--plan"]);
    assert_eq!(conflict.status.code(), Some(2));
    let threads = invoke(&["--threads", "0", "--plan"]);
    assert_eq!(threads.status.code(), Some(2));
    assert!(error(&threads).contains("invalid value"));

    let excessive_threads = invoke(&["--threads", "65", "--plan"]);
    assert_eq!(excessive_threads.status.code(), Some(2));
    assert!(error(&excessive_threads).contains("cannot exceed 64"));
}

#[test]
fn config_init_without_explicit_path_respects_xdg_config_home() {
    let temp = TestDir::new();
    let output = Command::new(env!("CARGO_BIN_EXE_security"))
        .arg("--config-init")
        .env("XDG_CONFIG_HOME", temp.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", error(&output));
    assert!(temp.path().join("simplesecurity/config.toml").exists());
}
