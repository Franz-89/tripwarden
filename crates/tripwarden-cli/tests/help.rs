mod common;

use common::args;
use tripwarden_cli::{Parsed, parse, write_help};

const MAIN: &str = include_str!("../../tripwarden/src/main.rs");
const ARGS: &str = include_str!("../src/args.rs");

fn help(topic: Option<&str>) -> String {
    let mut out = Vec::new();
    write_help(topic, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn quoted(text: &str) -> impl Iterator<Item = &str> {
    text.split('"').skip(1).step_by(2)
}

/// The command names that `tripwarden` reads today, taken from its source as text.
fn names_of_the_program() -> Vec<&'static str> {
    let program = MAIN.split("#[cfg(test)]").next().unwrap();
    let mut names = Vec::new();
    for mark in ["subcommand == \"", "subcommand != \""] {
        for rest in program.split(mark).skip(1) {
            names.extend(rest.split('"').next());
        }
    }
    // Lists such as ["a", "b"].iter().
    let lists: Vec<&str> = program.split(".iter()").collect();
    for before in &lists[..lists.len() - 1] {
        if let Some((_, list)) = before
            .trim_end()
            .strip_suffix(']')
            .and_then(|s| s.rsplit_once('['))
        {
            names.extend(quoted(list));
        }
    }
    if let Some((_, rest)) = ARGS.split_once("const NAMES:") {
        let list = rest.split_once("= [").unwrap().1.split(']').next().unwrap();
        names.extend(quoted(list));
    }
    names.retain(|name| !name.starts_with('-'));
    names.sort_unstable();
    names.dedup();
    names
}

/// The options that the help of a command lists.
fn options(text: &str) -> Vec<&str> {
    let Some((_, rest)) = text.split_once("Options:\n") else {
        return Vec::new();
    };
    let listed = rest.split("\n\n").next().unwrap();
    listed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect()
}

fn examples(text: &str) -> Vec<&str> {
    let rest = text.split_once("Examples:\n").unwrap().1;
    let listed = rest.split("\n\n").next().unwrap();
    listed.lines().map(str::trim).collect()
}

/// The arguments of an example, without the quotes a shell would take away.
fn line(example: &str) -> String {
    example
        .strip_prefix("tripwarden ")
        .unwrap_or_else(|| panic!("{example}"))
        .replace('"', "")
}

#[test]
fn every_command_of_the_program_has_help() {
    let names = names_of_the_program();
    assert!(names.len() >= 24 && names.contains(&"record"), "{names:?}");
    let all = help(None);
    for name in names.into_iter().chain(["help", "watch", "scan"]) {
        let text = help(Some(name));
        assert!(text.starts_with(&format!("tripwarden {name}: ")), "{text}");
        for part in [
            "Usage:\n",
            "Examples:\n",
            "Administrator: ",
            "Exit codes:\n",
        ] {
            assert!(text.contains(part), "{name}: no {part}");
        }
        assert!(
            all.contains(&format!("\n  {name} ")),
            "{name} is not in the list"
        );
        assert!((1..=2).contains(&examples(&text).len()), "{name}");
        assert!(
            text.is_ascii() && text.lines().all(|line| line.len() <= 100),
            "{name}"
        );
    }
    assert!(all.contains("Exit codes:\n  0 "));
}

#[test]
fn every_example_is_a_command_that_exists_with_options_that_exist() {
    for name in names_of_the_program()
        .into_iter()
        .chain(["help", "watch", "scan"])
    {
        for example in examples(&help(Some(name))) {
            let line = line(example);
            assert_eq!(line.split_whitespace().next(), Some(name), "{example}");
            let library = tripwarden_cli::handles(name);
            if library {
                let parsed = parse(&args(&line));
                assert!(
                    matches!(parsed, Ok(Parsed::Run(_))),
                    "{example}: {parsed:?}"
                );
            } else {
                for flag in line.split_whitespace().filter(|w| w.starts_with("--")) {
                    let known = name == "help" || MAIN.contains(&format!("\"{flag}\""));
                    assert!(known, "{example}: {flag}");
                }
            }
        }
    }
}

#[test]
fn the_options_listed_are_those_that_are_read() {
    let flags: Vec<&str> = quoted(ARGS)
        // `--` alone ends the options, and is none of them.
        .filter(|text| text.starts_with("--") && !text.contains(' '))
        .filter(|text| !["--", "--help"].contains(text))
        .collect();
    assert!(flags.contains(&"--fail-on") && flags.contains(&"--json"));
    for name in names_of_the_program().into_iter().chain(["watch", "scan"]) {
        let text = help(Some(name));
        let listed = options(&text);
        if !tripwarden_cli::handles(name) {
            for flag in listed {
                assert!(MAIN.contains(&format!("\"{flag}\"")), "{name} {flag}");
            }
            continue;
        }
        for flag in &flags {
            let read = match parse(&args(&format!("{name} {flag} 1"))) {
                Ok(_) => true,
                Err(error) => !error
                    .message
                    .starts_with(&format!("unknown argument '{flag}'")),
            };
            assert_eq!(read, listed.contains(flag), "{name} {flag}");
        }
    }
}

#[test]
fn help_is_asked_in_three_ways() {
    for line in ["help", "--help", "-h"] {
        assert_eq!(parse(&args(line)), Ok(Parsed::Help(None)), "{line}");
    }
    for line in ["help record", "record --help"] {
        // The arguments of `record` are read by the program, not here.
        let read = parse(&args(line));
        assert_eq!(
            read == Ok(Parsed::Help(Some("record"))),
            line.starts_with("help"),
            "{line}"
        );
    }
    // Also about help itself.
    for line in ["help --help", "help -h", "--help --help"] {
        let read = parse(&args(line));
        assert_eq!(read, Ok(Parsed::Help(Some("help"))), "{line}");
    }
    assert_eq!(parse(&args("help watch")), Ok(Parsed::Help(Some("watch"))));
    assert_eq!(parse(&args("watch -h")), Ok(Parsed::Help(Some("watch"))));
    let error = parse(&args("help frobnicate")).unwrap_err();
    assert!(error.message.contains("no help"), "{error:?}");
}
