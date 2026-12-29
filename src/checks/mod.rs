pub mod clamav;
pub mod freshclam;
pub mod journalctl;
pub mod loginctl;
pub mod opensnitch;
pub mod pacman;
pub mod rkhunter;
pub mod ss;
pub mod systemctl;
pub mod ufw;

fn read_output_lines(
    path: &std::path::Path,
    trim_edges: bool,
    visit: impl FnMut(&simplesecurity::output::OutputLine),
) -> Result<(), String> {
    std::fs::File::open(path)
        .and_then(|file| simplesecurity::output::visit_lines(file, trim_edges, visit))
        .map_err(|error| format!("cannot classify output {}: {error}", path.display()))
}
