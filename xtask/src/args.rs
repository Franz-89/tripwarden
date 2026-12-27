//! Command-line parsing. Messages never repeat what was typed, which may hold paths.

use std::ffi::OsString;
use std::path::PathBuf;

pub const USAGE: &str = "\
usage:
  cargo xtask bench idle [--minutes <n>]
  cargo xtask bench build --project <folder> [--runs <n>]";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Idle { minutes: u64 },
    Build { project: PathBuf, runs: usize },
}

pub fn parse(args: &[OsString]) -> Result<Command, String> {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        return Ok(Command::Help);
    }
    let [bench, target, options @ ..] = args else {
        return Err("expected 'bench idle' or 'bench build'".to_owned());
    };
    if bench != "bench" || (target != "idle" && target != "build") {
        return Err("expected 'bench idle' or 'bench build'".to_owned());
    }
    let idle = target == "idle";

    let (mut minutes, mut runs, mut project) = (30, 5, None);
    let mut options = options.iter();
    while let Some(option) = options.next() {
        let value = options.next().ok_or("an option is missing its value")?;
        if idle && option == "--minutes" {
            minutes = positive(value, "--minutes")?;
            minutes.checked_mul(60).ok_or("--minutes is too large")?;
        } else if !idle && option == "--runs" {
            runs =
                usize::try_from(positive(value, "--runs")?).map_err(|_| "--runs is too large")?;
        } else if !idle && option == "--project" && !value.is_empty() {
            project = Some(PathBuf::from(value));
        } else {
            return Err("unknown or empty argument".to_owned());
        }
    }

    if idle {
        return Ok(Command::Idle { minutes });
    }
    let project = project.ok_or("missing required option --project")?;
    Ok(Command::Build { project, runs })
}

fn positive(value: &OsString, option: &str) -> Result<u64, String> {
    value
        .to_str()
        .and_then(|text| text.parse().ok())
        .filter(|&number| number > 0)
        .ok_or_else(|| format!("{option} expects a positive integer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(items: &[&str]) -> Result<Command, String> {
        parse(&items.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn parses_both_commands_with_defaults_and_options() {
        assert_eq!(
            parsed(&["bench", "idle"]),
            Ok(Command::Idle { minutes: 30 })
        );
        assert_eq!(
            parsed(&["bench", "idle", "--minutes", "1"]),
            Ok(Command::Idle { minutes: 1 })
        );
        let build = |runs| Command::Build {
            project: PathBuf::from("demo"),
            runs,
        };
        assert_eq!(
            parsed(&["bench", "build", "--project", "demo"]),
            Ok(build(5))
        );
        assert_eq!(
            parsed(&["bench", "build", "--runs", "2", "--project", "demo"]),
            Ok(build(2))
        );
        assert_eq!(parsed(&["bench", "build", "-h"]), Ok(Command::Help));
    }

    #[test]
    fn rejects_invalid_arguments() {
        for bad in [
            &[][..],
            &["bench"],
            &["bench", "other"],
            &["bench", "idle", "--minutes"],
            &["bench", "idle", "--minutes", "0"],
            &["bench", "idle", "--minutes", "18446744073709551615"],
            &["bench", "idle", "--runs", "2"],
            &["bench", "build"],
            &["bench", "build", "--project", ""],
            &["bench", "build", "--project", "demo", "--runs", "x"],
        ] {
            assert!(parsed(bad).is_err(), "accepted {bad:?}");
        }
    }
}
