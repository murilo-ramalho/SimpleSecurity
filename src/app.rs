use crate::{
    cli::Tool,
    config::{Config, Profile},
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
