use crate::{
    cli::Tool,
    config::{Config, Profile},
    dependencies,
    install::{self, confirm_install},
};
use simplesecurity::{
    report::ParallelExecution,
    report::{ReportStore, ReportWriter},
    runner::{CancellationToken, CommandSpec, Runner, TaskStatus},
};
use std::{
    io::{self, IsTerminal, Write},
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
    if tools.contains(&Tool::Freshclam) {
        println!(
            "signature directory = {}",
            config.clamav.signature_directory.display()
        );
    }
    if !tools.contains(&Tool::Clamav) {
        return;
    }
    println!("paths:");
    let paths =
        crate::checks::clamav::paths_for_profile(&config.clamav.paths, profile == Profile::Full);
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

pub fn run_tools_audit(
    config: &Config,
    profile: Profile,
    tools: &[Tool],
) -> Result<ExitCode, String> {
    run_tools_audit_mode(config, profile, tools, false)
}

pub fn run_freshclam_update(config: &Config) -> Result<ExitCode, String> {
    run_tools_audit_mode(config, Profile::Default, &[Tool::Freshclam], true)
}

fn run_tools_audit_mode(
    config: &Config,
    profile: Profile,
    tools: &[Tool],
    update_only: bool,
) -> Result<ExitCode, String> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(
            "run security as a regular user; privileges are requested for individual checks".into(),
        );
    }
    if tools.is_empty() {
        return Err("no audit tools were selected".into());
    }

    let mut unique_tools = std::collections::HashSet::new();
    for tool in tools {
        if !unique_tools.insert(*tool) {
            return Err(format!("audit tool selected more than once: {tool}"));
        }
        tool_details(*tool)?;
    }

    let details = tools
        .iter()
        .map(|tool| {
            let (package, executable, scope) = tool_details(*tool)?;
            Ok((*tool, package, executable, scope, arch_binary(executable)))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let cancellation = CancellationToken::from_process_signals()
        .map_err(|error| format!("cannot install signal handlers: {error}"))?;
    let journal_window_hours =
        crate::checks::journalctl::effective_window_hours(profile, config.journalctl.since_hours);
    let clamav_paths =
        crate::checks::clamav::paths_for_profile(&config.clamav.paths, profile == Profile::Full);
    let freshclam_status = (!update_only)
        .then(|| {
            details
                .iter()
                .any(|(tool, _, _, _, program)| *tool == Tool::Freshclam && program.is_some())
                .then(|| {
                    crate::checks::freshclam::inspect_signature_directory(
                        &config.clamav.signature_directory,
                        std::time::SystemTime::now(),
                    )
                })
        })
        .flatten();
    let store = ReportStore::from_environment()?;
    let mut check_names = Vec::new();
    let mut scopes = Vec::new();
    for (tool, _, _, scope, program) in &details {
        if program.is_none() {
            check_names.push(format!("{tool}-install"));
        }
        check_names.push(if update_only && *tool == Tool::Freshclam {
            "freshclam-update".to_owned()
        } else {
            tool.to_string()
        });
        scopes.push(if *tool == Tool::Journalctl {
            format!(
                "System authentication journal events (auth/authpriv), last {journal_window_hours} hours"
            )
        } else if update_only && *tool == Tool::Freshclam {
            "Explicit FreshClam signature database update using the native FreshClam configuration".to_owned()
        } else if *tool == Tool::Clamav {
            format!(
                "ClamAV scan paths: [{}]; configured exclusions: [{}]; requested concurrent scans: {} (existing daemon capacity may be different)",
                clamav_paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                config
                    .clamav
                    .exclude
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                config.clamav.threads
            )
        } else if *tool == Tool::Freshclam {
            freshclam_status
                .as_ref()
                .map(|status| status.scope.clone())
                .unwrap_or_else(|| (*scope).to_owned())
        } else {
            (*scope).to_owned()
        });
    }
    let mut report = store.create(crate::config::profile_name(profile), scopes, check_names)?;

    let mut commands = Vec::new();
    let mut clamav_input = None;
    let mut clamav_worker_commands = None;
    let mut _clamav_worker_lists = Vec::new();
    let mut clamav_worker_count = 0;
    for (tool, package, _, _, initial_program) in details {
        let check_name = if update_only && tool == Tool::Freshclam {
            "freshclam-update".to_owned()
        } else {
            tool.to_string()
        };
        let install_name = format!("{}-install", tool);
        let prepared = prepare_dependency(
            config,
            &mut report,
            &cancellation,
            tool,
            package,
            &install_name,
            initial_program,
        )?;
        let program = match prepared {
            DependencyState::Ready(program) => program,
            DependencyState::Skipped(reason) => {
                report.skip_check(&check_name, reason)?;
                continue;
            }
            DependencyState::Interrupted => return finish_report(&report),
        };

        println!("Checking {check_name}...");
        let command = match tool {
            Tool::Clamav => {
                let input = match crate::checks::clamav::ScanInput::create(
                    &clamav_paths,
                    &config.clamav.exclude,
                ) {
                    Ok(input) => input,
                    Err(reason) => {
                        report.skip_check(&check_name, reason)?;
                        continue;
                    }
                };
                println!(
                    "ClamAV inventory: {} regular files selected after exclusions and mount checks.",
                    input.file_count
                );
                if input.file_count == 0 {
                    let reason = if input.findings.is_empty() {
                        "no regular files remained in the selected ClamAV paths".to_owned()
                    } else {
                        format!(
                            "no regular files remained in the selected ClamAV paths; {}",
                            input
                                .findings
                                .iter()
                                .map(|finding| finding.message.as_str())
                                .collect::<Vec<_>>()
                                .join("; ")
                        )
                    };
                    report.skip_check(&check_name, reason)?;
                    continue;
                }
                let worker_lists = match input.worker_lists(config.clamav.threads) {
                    Ok(lists) => lists,
                    Err(reason) => {
                        report.skip_check(&check_name, reason)?;
                        continue;
                    }
                };
                clamav_worker_count = worker_lists.len();
                println!(
                    "ClamAV will use up to {clamav_worker_count} concurrent scanner processes (requested {}).",
                    config.clamav.threads
                );
                clamav_worker_commands = Some(
                    worker_lists
                        .iter()
                        .enumerate()
                        .map(|(index, worker)| {
                            crate::checks::clamav::scan_command(
                                program.clone(),
                                &worker.file_list,
                                index + 1,
                            )
                        })
                        .collect::<Vec<_>>(),
                );
                _clamav_worker_lists = worker_lists;
                clamav_input = Some(input);
                CommandSpec::new("clamav", program)
            }
            Tool::Freshclam if update_only => {
                crate::checks::freshclam::update_command(program, config.general.interactive)
            }
            Tool::Freshclam => crate::checks::freshclam::version_command(program),
            Tool::Ufw => crate::checks::ufw::status_command(program),
            Tool::Pacman => crate::checks::pacman::package_integrity_command(program),
            Tool::Rkhunter => crate::checks::rkhunter::check_command(
                program,
                config.general.interactive && io::stdin().is_terminal(),
            ),
            Tool::Opensnitch => {
                let Some(systemctl) = arch_binary("systemctl") else {
                    report.skip_check(
                        &check_name,
                        "systemctl is unavailable; cannot query the OpenSnitch service",
                    )?;
                    continue;
                };
                crate::checks::opensnitch::service_status_command(systemctl)
            }
            Tool::Ss => crate::checks::ss::sockets_command(program),
            Tool::Systemctl => crate::checks::systemctl::active_services_command(program),
            Tool::Loginctl => crate::checks::loginctl::sessions_command(program),
            Tool::Journalctl => crate::checks::journalctl::authentication_events_command(
                program,
                journal_window_hours,
            ),
            _ => return Err(format!("audit is not implemented for {tool}")),
        };
        commands.push(command);
    }

    if commands.is_empty() {
        report.complete()?;
    } else {
        let parallel = clamav_worker_commands.as_ref().map(|worker_commands| {
            (
                ParallelExecution {
                    check_name: "clamav",
                    commands: worker_commands,
                    max_parallel: config.clamav.threads,
                    preflight: if config.general.interactive && io::stdin().is_terminal() {
                        Some(crate::checks::clamav::privilege_preflight_command())
                    } else {
                        None
                    },
                    lifecycle: Some(crate::checks::clamav::daemon_lifecycle(
                        arch_binary("systemctl").unwrap_or_else(|| "/usr/bin/systemctl".into()),
                    )),
                    aggregate: crate::checks::clamav::aggregate_scan_results,
                },
                crate::checks::clamav::aggregate_scan_output
                    as simplesecurity::report::StreamedAggregation,
            )
        });
        report.execute_sequence_streamed(
            &Runner::default(),
            &commands,
            &cancellation,
            parallel,
            |result, paths| {
                Ok(match result.name.as_str() {
                    "clamav" => {
                        let mut findings = crate::checks::clamav::classify_scan_output(
                            paths,
                            config.clamav.threads,
                            clamav_worker_count,
                        )?;
                        if let Some(input) = &clamav_input {
                            findings.extend(input.findings.clone());
                        }
                        findings
                    }
                    "freshclam" => freshclam_status
                        .as_ref()
                        .map(|status| status.findings.clone())
                        .unwrap_or_default(),
                    "ufw" => crate::checks::ufw::classify_status_output(result, paths)?,
                    "pacman" => crate::checks::pacman::classify_integrity_output(result, paths)?,
                    "rkhunter" => crate::checks::rkhunter::classify_output(result, paths)?,
                    "opensnitch" => {
                        crate::checks::opensnitch::classify_service_output(result, paths)?
                    }
                    "ss" => crate::checks::ss::classify_sockets(result),
                    "systemctl" => crate::checks::systemctl::classify_active_services(result),
                    "loginctl" => crate::checks::loginctl::classify_sessions(result),
                    "journalctl" => {
                        crate::checks::journalctl::classify_authentication_events(result)
                    }
                    _ => Vec::new(),
                })
            },
        )?;
    }
    finish_report(&report)
}

fn tool_details(tool: Tool) -> Result<(&'static str, &'static str, &'static str), String> {
    match tool {
        Tool::Freshclam => Ok((
            "clamav",
            "freshclam",
            "FreshClam version and local signature database age",
        )),
        Tool::Clamav => Ok((
            "clamav",
            "clamdscan",
            "ClamAV multi-scan of selected paths through the configured clamd daemon",
        )),
        Tool::Pacman => Ok((
            "pacman",
            "pacman",
            "integrity of installed package files, including available metadata",
        )),
        Tool::Rkhunter => Ok((
            "rkhunter",
            "rkhunter",
            "Rkhunter local rootkit and integrity checks",
        )),
        Tool::Ufw => Ok(("ufw", "ufw", "UFW status and UFW-managed rules")),
        Tool::Opensnitch => Ok((
            "opensnitch",
            "opensnitchd",
            "OpenSnitch daemon service state; this does not validate firewall rules",
        )),
        Tool::Ss => Ok((
            "iproute2",
            "ss",
            "TCP and UDP sockets, listeners, and connections visible to this user",
        )),
        Tool::Systemctl => Ok((
            "systemd",
            "systemctl",
            "active system services reported by systemd",
        )),
        Tool::Loginctl => Ok((
            "systemd",
            "loginctl",
            "sessions visible to the systemd login manager",
        )),
        Tool::Journalctl => Ok((
            "systemd",
            "journalctl",
            "system authentication and authorization journal entries",
        )),
        _ => Err(format!("audit is not implemented for {tool}")),
    }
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
    let (_, executable_name, _) = tool_details(tool)?;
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
    let installation = report.execute_recorded_streamed(
        &Runner::default(),
        &install_command,
        cancellation,
        |_, _| Ok(Vec::new()),
    )?;
    println!(
        "Installation process: {:?}, duration {} ms",
        installation.status,
        installation.duration.as_millis()
    );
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

fn finish_report(report: &ReportWriter) -> Result<ExitCode, String> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    report.write_to(&mut output)?;
    output.flush().map_err(|error| error.to_string())?;
    Ok(ExitCode::from(report.report().exit_code()))
}
