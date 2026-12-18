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

pub fn run_tool_audit(config: &Config, profile: Profile, tool: Tool) -> Result<ExitCode, String> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(
            "run security as a regular user; privileges are requested for individual checks".into(),
        );
    }

    let check_name = tool.to_string();
    let install_name = format!("{check_name}-install");
    let (package_name, scope) = match tool {
        Tool::Ufw => ("ufw", "UFW status and UFW-managed rules"),
        Tool::Ss => (
            "iproute2",
            "TCP and UDP sockets, listeners, and connections visible to this user",
        ),
        _ => return Err(format!("audit is not implemented for {tool}")),
    };
    let executable_name = match tool {
        Tool::Ufw => "ufw",
        Tool::Ss => "ss",
        _ => return Err(format!("audit is not implemented for {tool}")),
    };
    let initial_program = arch_binary(executable_name);
    let cancellation = CancellationToken::from_process_signals()
        .map_err(|error| format!("cannot install signal handlers: {error}"))?;
    let store = ReportStore::from_environment()?;
    let check_names = if initial_program.is_some() {
        vec![check_name.as_str()]
    } else {
        vec![install_name.as_str(), check_name.as_str()]
    };
    let mut report = store.create(
        crate::config::profile_name(profile),
        vec![scope.into()],
        check_names,
    )?;
    let prepared = prepare_dependency(
        config,
        &mut report,
        &cancellation,
        tool,
        package_name,
        &install_name,
        initial_program,
    )?;
    let program = match prepared {
        DependencyState::Ready(program) => program,
        DependencyState::Skipped(reason) => {
            report.skip_check(&check_name, reason)?;
            report.complete()?;
            return finish_report(&report, &store);
        }
        DependencyState::Interrupted => return finish_report(&report, &store),
    };

    println!("Checking {check_name}...");
    let command = match tool {
        Tool::Ufw => crate::checks::ufw::status_command(program),
        Tool::Ss => crate::checks::ss::sockets_command(program),
        _ => return Err(format!("audit is not implemented for {tool}")),
    };
    let classify = match tool {
        Tool::Ufw => crate::checks::ufw::classify_status,
        Tool::Ss => crate::checks::ss::classify_sockets,
        _ => return Err(format!("audit is not implemented for {tool}")),
    };
    report.execute_sequence(&Runner::default(), &[command], &cancellation, classify)?;
    finish_report(&report, &store)
}

enum DependencyState {
    Ready(std::path::PathBuf),
    Skipped(String),
    Interrupted,
}

fn prepare_dependency(
    config: &Config,
    report: &mut ReportWriter,
    cancellation: &CancellationToken,
    tool: Tool,
    package_name: &str,
    install_name: &str,
    initial_program: Option<std::path::PathBuf>,
) -> Result<DependencyState, String> {
    let check_name = tool.to_string();
    let executable_name = match tool {
        Tool::Ufw => "ufw",
        Tool::Ss => "ss",
        _ => return Err(format!("audit is not implemented for {tool}")),
    };
    if let Some(program) = initial_program {
        return Ok(DependencyState::Ready(program));
    }

    println!("{check_name} is not installed (Arch package: {package_name}).");
    let stdin = io::stdin();
    if !config.general.interactive || !stdin.is_terminal() {
        report.skip_check(
            install_name,
            "installation was not offered in non-interactive mode",
        )?;
        return Ok(DependencyState::Skipped(format!(
            "{package_name} package is missing; installation was not offered in non-interactive mode"
        )));
    }

    let approved = {
        let mut input = io::BufReader::new(stdin.lock());
        let stdout = io::stdout();
        let mut output = stdout.lock();
        match confirm_install(&[package_name], &mut input, &mut output) {
            Ok(approved) => approved,
            Err(error) => {
                if cancellation.is_cancelled() {
                    report.interrupt_with_signal(cancellation.signal().unwrap_or(libc::SIGINT))?;
                    return Ok(DependencyState::Interrupted);
                }
                report.skip_check(install_name, "could not read installation confirmation")?;
                return Ok(DependencyState::Skipped(format!(
                    "could not read installation confirmation: {error}"
                )));
            }
        }
    };
    if !approved {
        report.skip_check(install_name, "installation declined")?;
        return Ok(DependencyState::Skipped("installation declined".into()));
    }

    let Some(pacman) = arch_binary("pacman") else {
        report.skip_check(install_name, "pacman is unavailable")?;
        return Ok(DependencyState::Skipped(
            "pacman is unavailable; install the dependency manually".into(),
        ));
    };

    println!("Starting package installation with explicit confirmation...");
    let install_command = install::pacman_install_command(install_name, &pacman, &[package_name]);
    let installation = Runner::default().run_one(&install_command, cancellation);
    println!(
        "Installation process: {:?}, duration {} ms",
        installation.status,
        installation.duration.as_millis()
    );
    report.record_result(&installation, Vec::new())?;
    if installation.status == TaskStatus::Interrupted {
        report.interrupt_with_signal(cancellation.signal().unwrap_or(libc::SIGINT))?;
        return Ok(DependencyState::Interrupted);
    }
    if installation.status != TaskStatus::Completed {
        let detail = installation
            .error
            .as_deref()
            .unwrap_or("package manager returned a non-zero status");
        return Ok(DependencyState::Skipped(format!(
            "{package_name} installation failed: {detail}"
        )));
    }
    match arch_binary(executable_name) {
        Some(program) => Ok(DependencyState::Ready(program)),
        None => Ok(DependencyState::Skipped(format!(
            "installation completed but {executable_name} is still unavailable"
        ))),
    }
}

fn arch_binary(name: &str) -> Option<std::path::PathBuf> {
    dependencies::find_executable(name, std::ffi::OsStr::new("/usr/bin"))
}

fn finish_report(report: &ReportWriter, store: &ReportStore) -> Result<ExitCode, String> {
    if let Some(rendered) = store.render_latest()? {
        print!("{rendered}");
    }
    Ok(ExitCode::from(report.report().exit_code()))
}
