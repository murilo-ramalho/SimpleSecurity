use std::process::ExitCode;

const HELP: &str = "SimpleSecurity - auditoria local de segurança no Linux\n\nUsage: security [OPTIONS]\n\nOptions:\n  -h, --help  Show this help message\n\nAudit commands are not implemented yet.\n";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);

    match args.next() {
        None => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        Some(option) if option == "--help" || option == "-h" => {
            print!("{HELP}");
            if let Some(extra) = args.next() {
                eprintln!("error: unexpected argument '{extra}'\n\n{HELP}");
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Some(option) => {
            eprintln!("error: unknown option '{option}'\n\n{HELP}");
            ExitCode::from(2)
        }
    }
}
