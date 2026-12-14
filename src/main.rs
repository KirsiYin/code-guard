mod cli;
mod formatters;
mod hooks;
mod mcp;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("codeguard error: {:#}", e);
            ExitCode::from(1)
        }
    }
}
