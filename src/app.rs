use crate::{
    cli::Tool,
    config::{Config, Profile},
    dependencies,
    install::{self, confirm_install},
};
use simplesecurity::{
    report::{ReportStore, ReportWriter},
    runner::{CancellationToken, Runner, TaskStatus},
};
use std::{
    io::{self, IsTerminal},
    process::ExitCode,
};

const NETWORK_TOOLS: [Tool; 4] = [Tool::Ufw, Tool::Opensnitch, Tool::Ss, Tool::Systemctl];

pub fn print_plan(config: &Config, profile: Profile, selected: &[Tool]) {
    println!("profile = {}", crate::config::profile_name(profile));
    println!("threads = {}", config.clamav.threads);
    println!("interactive = {}", config.general.interactive);
    println!("tools:");
    let tools = selected_tools(config, profile, selected);
    for tool in &tools {
        println!("  {tool}");
    }
    if !tools.contains(&Tool::Clamav) {
        return;
    }
    println!("paths:");
    let mut paths = config.clamav.paths.clone();
    if profile == Profile::Full {
        for path in ["/home", "/root", "/tmp", "/var/tmp"] {
            let path = std::path::PathBuf::from(path);
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    for path in paths {
        println!("  {}", path.display());
    }
    println!("excluded paths:");
    for path in &config.clamav.exclude {
        println!("  {}", path.display());
    }
}

pub fn selected_tools(config: &Config, profile: Profile, selected: &[Tool]) -> Vec<Tool> {
    if !selected.is_empty() {
        selected.to_vec()
    } else if profile == Profile::Network {
        NETWORK_TOOLS
            .into_iter()
            .filter(|tool| config.tools.enabled(*tool))
            .collect()
    } else {
        Tool::ALL
            .into_iter()
            .filter(|tool| config.tools.enabled(*tool))
            .collect()
    }
}

pub fn run_ufw_audit(config: &Config, profile: Profile) -> Result<ExitCode, String> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(
            "run security as a regular user; privileges are requested for individual checks".into(),
        );
    }

    let cancellation = CancellationToken::from_process_signals()
        .map_err(|error| format!("cannot install signal handlers: {error}"))?;
    let store = ReportStore::from_environment()?;
    let mut report = store.create(
        crate::config::profile_name(profile),
        vec!["UFW status and UFW-managed rules".into()],
        ["ufw-install", "ufw"],
    )?;
    let mut ufw = arch_binary("ufw");
    if ufw.is_some() {
        report.skip_check("ufw-install", "ufw package is already installed")?;
    }

    if ufw.is_none() {
        println!("UFW is not installed (Arch package: ufw).");
        let stdin = io::stdin();
        let can_prompt = config.general.interactive && stdin.is_terminal();
        if !can_prompt {
            return skip_install_and_ufw(
                &mut report,
                &store,
                "installation was not offered in non-interactive mode",
                "ufw package is missing; installation was not offered in non-interactive mode",
            );
        }

        let approved = {
            let mut input = io::BufReader::new(stdin.lock());
            let stdout = io::stdout();
            let mut output = stdout.lock();
            match confirm_install(&["ufw"], &mut input, &mut output) {
                Ok(approved) => approved,
                Err(error) => {
                    if cancellation.is_cancelled() {
                        report
                            .interrupt_with_signal(cancellation.signal().unwrap_or(libc::SIGINT))?;
                        return finish_report(&report, &store);
                    }
                    return skip_install_and_ufw(
                        &mut report,
                        &store,
                        "could not read installation confirmation",
                        &format!("could not read installation confirmation: {error}"),
                    );
                }
            }
        };
        if !approved {
            return skip_install_and_ufw(
                &mut report,
                &store,
                "installation declined",
                "installation declined",
            );
        }

        let Some(pacman) = arch_binary("pacman") else {
            return skip_install_and_ufw(
                &mut report,
                &store,
                "pacman is unavailable",
                "pacman is unavailable; install ufw manually",
            );
        };

        println!("Starting package installation with explicit confirmation...");
        let install_command = install::pacman_install_command(&pacman, &["ufw"]);
        let installation = Runner::default().run_one(&install_command, &cancellation);
        println!(
            "Package installation process: {:?}, duration {} ms",
            installation.status,
            installation.duration.as_millis()
        );
        report.record_result(&installation, Vec::new())?;
        if installation.status == TaskStatus::Interrupted {
            report.interrupt_with_signal(cancellation.signal().unwrap_or(libc::SIGINT))?;
            return finish_report(&report, &store);
        }
        if installation.status != TaskStatus::Completed {
            let detail = installation
                .error
                .as_deref()
                .unwrap_or("package manager returned a non-zero status");
            return skip_ufw(
                &mut report,
                &store,
                &format!("ufw installation failed: {detail}"),
            );
        }
        ufw = arch_binary("ufw");
        if ufw.is_none() {
            return skip_ufw(
                &mut report,
                &store,
                "installation completed but ufw executable is still unavailable",
            );
        }
    }

    let Some(ufw_program) = ufw else {
        return skip_install_and_ufw(
            &mut report,
            &store,
            "installation was not attempted",
            "ufw executable is unavailable",
        );
    };
    println!("Checking UFW status...");
    let command = crate::checks::ufw::status_command(ufw_program);
    report.execute_sequence(
        &Runner::default(),
        &[command],
        &cancellation,
        crate::checks::ufw::classify_status,
    )?;
    finish_report(&report, &store)
}

fn arch_binary(name: &str) -> Option<std::path::PathBuf> {
    dependencies::find_executable(name, std::ffi::OsStr::new("/usr/bin"))
}

fn skip_ufw(
    report: &mut ReportWriter,
    store: &ReportStore,
    reason: &str,
) -> Result<ExitCode, String> {
    report.skip_check("ufw", reason)?;
    report.complete()?;
    finish_report(report, store)
}

fn skip_install_and_ufw(
    report: &mut ReportWriter,
    store: &ReportStore,
    install_reason: &str,
    check_reason: &str,
) -> Result<ExitCode, String> {
    report.skip_check("ufw-install", install_reason)?;
    skip_ufw(report, store, check_reason)
}

fn finish_report(report: &ReportWriter, store: &ReportStore) -> Result<ExitCode, String> {
    if let Some(rendered) = store.render_latest()? {
        print!("{rendered}");
    }
    Ok(ExitCode::from(report.report().exit_code()))
}
