//! `ruki` command-line entry point. All logic lives in the library (`ruki::run`).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let env = ruki::Environment::host();
    let status = ruki::run(
        std::env::args_os(),
        &env,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    status.into()
}
