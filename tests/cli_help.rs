use std::process::Command;

fn security() -> Command {
    Command::new(env!("CARGO_BIN_EXE_security"))
}

#[test]
fn help_flag_prints_usage_and_succeeds() {
    let output = security().arg("--help").output().expect("run security");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("help is UTF-8");
    assert!(stdout.contains("Usage: security"));
    assert!(stdout.contains("--help"));
    assert!(stdout.contains("--doctor"));
}

#[test]
fn short_help_flag_prints_usage_and_succeeds() {
    let output = security().arg("-h").output().expect("run security");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("help is UTF-8");
    assert!(stdout.contains("Usage: security"));
}

#[test]
fn unknown_argument_is_rejected_with_usage_error() {
    let output = security()
        .arg("--not-a-real-option")
        .output()
        .expect("run security");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("error is UTF-8");
    assert!(stderr.contains("unexpected argument"));
}

#[test]
fn no_arguments_explains_audit_is_not_implemented() {
    let output = security().output().expect("run security");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("error is UTF-8");
    assert!(stderr.contains("audit execution is not implemented yet"));
}

#[test]
fn help_flag_is_honored_even_with_an_extra_argument() {
    let output = security()
        .args(["--help", "unexpected"])
        .output()
        .expect("run security");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("help is UTF-8");
    assert!(stdout.contains("Usage: security"));
}
