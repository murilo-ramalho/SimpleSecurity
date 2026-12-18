use std::path::PathBuf;

use simplesecurity::{
    report::Finding,
    runner::{CommandSpec, TaskResult},
};

pub fn sockets_command(program: PathBuf) -> CommandSpec {
    CommandSpec::new("ss", program).args(["-H", "-a", "-n", "-t", "-u", "-p"])
}

pub fn classify_sockets(_result: &TaskResult) -> Vec<Finding> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use simplesecurity::runner::Privilege;

    #[test]
    fn command_lists_all_tcp_udp_sockets_numerically_without_elevation() {
        let command = sockets_command(PathBuf::from("/usr/bin/ss"));

        assert_eq!(command.name, "ss");
        assert_eq!(command.program, PathBuf::from("/usr/bin/ss"));
        assert_eq!(command.args, ["-H", "-a", "-n", "-t", "-u", "-p"]);
        assert_eq!(command.privilege, Privilege::None);
    }
}
