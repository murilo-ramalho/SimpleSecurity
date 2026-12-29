use clap::{ArgGroup, Parser, ValueEnum};
use std::{ffi::OsString, num::NonZeroUsize, path::PathBuf, process::ExitCode};

use crate::{
    app,
    config::{self, Config, Profile},
};
use simplesecurity::report::ReportStore;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, ValueEnum)]
pub enum Tool {
    Freshclam,
    Clamav,
    Rkhunter,
    Lynis,
    Pacman,
    Ufw,
    Opensnitch,
    Ss,
    Systemctl,
    Loginctl,
    Journalctl,
}

impl Tool {
    pub const ALL: [Self; 11] = [
        Self::Freshclam,
        Self::Clamav,
        Self::Rkhunter,
        Self::Lynis,
        Self::Pacman,
        Self::Ufw,
        Self::Opensnitch,
        Self::Ss,
        Self::Systemctl,
        Self::Loginctl,
        Self::Journalctl,
    ];
}

impl std::fmt::Display for Tool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Freshclam => "freshclam",
            Self::Clamav => "clamav",
            Self::Rkhunter => "rkhunter",
            Self::Lynis => "lynis",
            Self::Pacman => "pacman",
            Self::Ufw => "ufw",
            Self::Opensnitch => "opensnitch",
            Self::Ss => "ss",
            Self::Systemctl => "systemctl",
            Self::Loginctl => "loginctl",
            Self::Journalctl => "journalctl",
        })
    }
}

#[derive(Debug, Parser)]
#[command(name = "security", version, about = "Local Linux security audit CLI")]
#[command(group(ArgGroup::new("config_action").args(["config_init", "config_show", "config_check"]).multiple(false)))]
pub struct Cli {
    #[arg(long, conflicts_with = "network")]
    full: bool,
    #[arg(long, conflicts_with = "full")]
    network: bool,
    #[arg(long)]
    threads: Option<NonZeroUsize>,
    #[arg(
        long,
        conflicts_with_all = [
            "full", "network", "threads", "paths", "plan", "doctor", "report",
            "config_init", "config_show", "config_check"
        ]
    )]
    update_only: bool,
    #[arg(long = "tool", value_enum, action = clap::ArgAction::Append)]
    tools: Vec<Tool>,
    #[arg(long = "path", action = clap::ArgAction::Append)]
    paths: Vec<PathBuf>,
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["config_show", "config_check", "plan", "doctor", "full", "network", "threads", "tools", "paths", "non_interactive"])]
    config_init: bool,
    #[arg(long, conflicts_with_all = ["config_init", "config_check", "plan", "doctor", "full", "network", "threads", "tools", "paths", "non_interactive"])]
    config_show: bool,
    #[arg(long, conflicts_with_all = ["config_init", "config_show", "plan", "doctor", "full", "network", "threads", "tools", "paths", "non_interactive"])]
    config_check: bool,
    #[arg(long)]
    plan: bool,
    #[arg(
        long,
        conflicts_with_all = ["config_init", "config_show", "config_check", "plan", "threads", "paths", "report"]
    )]
    doctor: bool,
    #[arg(long)]
    non_interactive: bool,
    #[arg(
        long,
        conflicts_with_all = [
            "config", "config_init", "config_show", "config_check", "full", "network",
            "threads", "tools", "paths", "plan", "doctor", "non_interactive"
        ]
    )]
    report: bool,
}

pub fn run(args: impl IntoIterator<Item = OsString>) -> Result<ExitCode, String> {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            print!("{error}");
            return Ok(ExitCode::SUCCESS);
        }
        Err(error) => return Err(error.to_string()),
    };
    if cli.config_init || cli.config_show || cli.config_check {
        let path = cli.config.unwrap_or_else(config::default_path);
        if cli.config_init {
            config::Config::init(&path)?;
            println!("Created configuration at {}", path.display());
            return Ok(ExitCode::SUCCESS);
        }
        let config = Config::load(&path)?;
        if cli.config_show {
            print!("{}", config::display(&config));
        } else {
            println!("Configuration is valid: {}", path.display());
        }
        return Ok(ExitCode::SUCCESS);
    }

    if cli.report {
        let store = ReportStore::from_environment()?;
        use std::io::Write;
        let mut output = std::io::BufWriter::new(std::io::stdout().lock());
        if !store.write_latest(&mut output)? {
            writeln!(output, "No reports found.").map_err(|error| error.to_string())?;
        }
        output.flush().map_err(|error| error.to_string())?;
        return Ok(ExitCode::SUCCESS);
    }

    let path = cli.config.unwrap_or_else(config::default_path);
    let mut config = Config::load(&path)?;
    if cli.non_interactive {
        config.general.interactive = false;
    }
    if let Some(threads) = cli.threads {
        if threads.get() > config::MAX_CLAMAV_THREADS {
            return Err(format!(
                "--threads cannot exceed {}",
                config::MAX_CLAMAV_THREADS
            ));
        }
        config.clamav.threads = threads.get();
    }
    if cli.update_only {
        if cli.tools.iter().any(|tool| *tool != Tool::Freshclam) {
            return Err("--update-only only supports FreshClam".into());
        }
        return app::run_freshclam_update(&config);
    }
    let has_selected_paths = !cli.paths.is_empty();
    if !cli.paths.is_empty() {
        for selected_path in &cli.paths {
            let metadata = std::fs::metadata(selected_path).map_err(|error| {
                format!(
                    "path does not exist or is inaccessible ({}): {error}",
                    selected_path.display()
                )
            })?;
            if !metadata.is_dir() {
                return Err(format!(
                    "path is not a directory: {}",
                    selected_path.display()
                ));
            }
        }
        config.clamav.paths = cli.paths;
    }
    let profile = if cli.full {
        Profile::Full
    } else if cli.network {
        Profile::Network
    } else {
        config.general.profile
    };
    if cli.doctor {
        let tools = app::selected_tools(&config, profile, &cli.tools);
        print!("{}", crate::dependencies::render(&tools));
        return Ok(ExitCode::SUCCESS);
    }
    if cli.plan {
        app::print_plan(&config, profile, &cli.tools);
        return Ok(ExitCode::SUCCESS);
    }
    let configured_tools = app::selected_tools(&config, profile, &[]);
    if cli.tools.is_empty()
        && !has_selected_paths
        && cli.threads.is_none()
        && profile == Profile::Default
        && configured_tools.iter().any(|tool| {
            !matches!(
                tool,
                Tool::Clamav
                    | Tool::Ufw
                    | Tool::Freshclam
                    | Tool::Rkhunter
                    | Tool::Pacman
                    | Tool::Opensnitch
                    | Tool::Ss
                    | Tool::Systemctl
                    | Tool::Loginctl
                    | Tool::Journalctl
            )
        })
    {
        print!("{}", Cli::command().render_help());
        eprintln!("Audit execution is not implemented yet.");
        return Err(
            "audit execution is not implemented yet; use --plan to preview the selection".into(),
        );
    }
    let tools = app::selected_tools(&config, profile, &cli.tools);
    if tools.is_empty() {
        return Err("no audit tools are enabled or selected".into());
    }
    let unsupported = tools
        .iter()
        .filter(|tool| {
            !matches!(
                tool,
                Tool::Clamav
                    | Tool::Ufw
                    | Tool::Freshclam
                    | Tool::Rkhunter
                    | Tool::Pacman
                    | Tool::Opensnitch
                    | Tool::Ss
                    | Tool::Systemctl
                    | Tool::Loginctl
                    | Tool::Journalctl
            )
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if !unsupported.is_empty() {
        return Err(format!(
            "selected checks are not implemented yet: {}",
            unsupported.join(", ")
        ));
    }
    if (cli.threads.is_some() || has_selected_paths) && !tools.contains(&Tool::Clamav) {
        return Err("--threads and --path currently apply only to the ClamAV check".into());
    }
    app::run_tools_audit(&config, profile, &tools)
}

use clap::CommandFactory;
