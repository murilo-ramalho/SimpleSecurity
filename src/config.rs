use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use crate::cli::Tool;

pub const MAX_CLAMAV_THREADS: usize = 64;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Default,
    Full,
    Network,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    pub profile: Profile,
    pub interactive: bool,
    pub progress: bool,
}

impl Default for General {
    fn default() -> Self {
        Self {
            profile: Profile::Default,
            interactive: true,
            progress: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tools {
    pub freshclam: bool,
    pub clamav: bool,
    pub rkhunter: bool,
    pub lynis: bool,
    pub pacman: bool,
    pub ufw: bool,
    pub opensnitch: bool,
    pub ss: bool,
    pub systemctl: bool,
    pub loginctl: bool,
    pub journalctl: bool,
}

impl Default for Tools {
    fn default() -> Self {
        Self {
            freshclam: true,
            clamav: true,
            rkhunter: true,
            lynis: true,
            pacman: true,
            ufw: true,
            opensnitch: true,
            ss: true,
            systemctl: true,
            loginctl: true,
            journalctl: true,
        }
    }
}

impl Tools {
    pub fn enabled(&self, tool: Tool) -> bool {
        match tool {
            Tool::Freshclam => self.freshclam,
            Tool::Clamav => self.clamav,
            Tool::Rkhunter => self.rkhunter,
            Tool::Lynis => self.lynis,
            Tool::Pacman => self.pacman,
            Tool::Ufw => self.ufw,
            Tool::Opensnitch => self.opensnitch,
            Tool::Ss => self.ss,
            Tool::Systemctl => self.systemctl,
            Tool::Loginctl => self.loginctl,
            Tool::Journalctl => self.journalctl,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Clamav {
    pub threads: usize,
    pub signature_directory: PathBuf,
    pub paths: Vec<PathBuf>,
    pub exclude: Vec<PathBuf>,
}

impl Default for Clamav {
    fn default() -> Self {
        Self {
            threads: 4,
            signature_directory: PathBuf::from("/var/lib/clamav"),
            paths: ["/etc", "/usr", "/boot", "/opt", "/var/lib/pacman/local"]
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            exclude: ["/var/cache", "/proc", "/sys", "/dev", "/run"]
                .into_iter()
                .map(PathBuf::from)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Journalctl {
    pub since_hours: u32,
}

impl Default for Journalctl {
    fn default() -> Self {
        Self { since_hours: 24 }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub tools: Tools,
    pub clamav: Clamav,
    pub journalctl: Journalctl,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let contents = match fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(format!("cannot read config {}: {error}", path.display())),
        };
        let config: Self = toml::from_str(&contents)
            .map_err(|error| format!("invalid config {}: {error}", path.display()))?;
        if config.clamav.threads == 0 {
            return Err("invalid config: clamav.threads must be greater than zero".into());
        }
        if config.clamav.threads > MAX_CLAMAV_THREADS {
            return Err(format!(
                "invalid config: clamav.threads cannot exceed {MAX_CLAMAV_THREADS}"
            ));
        }
        if !config.clamav.signature_directory.is_absolute() {
            return Err("invalid config: clamav.signature_directory must be absolute".into());
        }
        if config
            .clamav
            .paths
            .iter()
            .chain(&config.clamav.exclude)
            .any(|path| !path.is_absolute())
        {
            return Err("invalid config: clamav path settings must be absolute".into());
        }
        if config.journalctl.since_hours == 0 {
            return Err("invalid config: journalctl.since_hours must be greater than zero".into());
        }
        Ok(config)
    }

    pub fn init(path: &Path) -> Result<(), String> {
        let parent = path.parent().ok_or("config path has no parent directory")?;
        fs::create_dir_all(parent).map_err(|error| {
            format!(
                "cannot create config directory {}: {error}",
                parent.display()
            )
        })?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|error| format!("cannot create config {}: {error}", path.display()))?;
        file.write_all(DEFAULT_CONFIG.as_bytes())
            .map_err(|error| format!("cannot write config {}: {error}", path.display()))
    }
}

pub fn default_path() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        return PathBuf::from(xdg).join("simplesecurity/config.toml");
    }
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config/simplesecurity/config.toml")
}

pub fn display(config: &Config) -> String {
    let mut output = format!(
        "profile = {}\ninteractive = {}\nprogress = {}\nthreads = {}\nsince_hours = {}\n",
        profile_name(config.general.profile),
        config.general.interactive,
        config.general.progress,
        config.clamav.threads,
        config.journalctl.since_hours
    );
    for tool in Tool::ALL {
        output.push_str(&format!("{} = {}\n", tool, config.tools.enabled(tool)));
    }
    output.push_str(&format!(
        "signature_directory = {:?}\npaths = {:?}\nexclude = {:?}\n",
        config.clamav.signature_directory, config.clamav.paths, config.clamav.exclude
    ));
    output
}

pub fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Full => "full",
        Profile::Network => "network",
    }
}

pub const DEFAULT_CONFIG: &str = r#"# SimpleSecurity user configuration. Defaults are safe to edit.
[general]
profile = "default"
interactive = true
progress = true

[tools]
freshclam = true
clamav = true
rkhunter = true
lynis = true
pacman = true
ufw = true
opensnitch = true
ss = true
systemctl = true
loginctl = true
journalctl = true

[clamav]
threads = 4
signature_directory = "/var/lib/clamav"
paths = ["/etc", "/usr", "/boot", "/opt", "/var/lib/pacman/local"]
exclude = ["/var/cache", "/proc", "/sys", "/dev", "/run"]

[journalctl]
since_hours = 24
"#;
