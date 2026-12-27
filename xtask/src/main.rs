//! Repository tasks invoked via `cargo xtask`.

#[cfg_attr(not(windows), allow(dead_code))]
mod args;
#[cfg(windows)]
mod bench;
#[cfg_attr(not(windows), allow(dead_code))]
mod report;
#[cfg(windows)]
mod win;

use std::process::ExitCode;

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("Tripwarden benchmarks only run on Windows.");
    ExitCode::from(1)
}

#[cfg(windows)]
fn main() -> ExitCode {
    let command: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args::parse(&command) {
        Ok(args::Command::Help) => Ok(format!("{}\n", args::USAGE)),
        Ok(args::Command::Idle { minutes }) => bench::idle(minutes),
        Ok(args::Command::Build { project, runs }) => bench::build(&project, runs),
        Err(msg) => Err(bench::Error::Failed(format!("{msg}\n{}", args::USAGE))),
    };
    match result {
        Ok(report) => {
            print!("{report}");
            ExitCode::SUCCESS
        }
        Err(bench::Error::NotElevated) => {
            eprintln!("Run this command as administrator.");
            ExitCode::from(2)
        }
        Err(bench::Error::Failed(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}
