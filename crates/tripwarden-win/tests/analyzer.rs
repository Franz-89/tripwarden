//! The analyzer against a program that answers well or misbehaves, chosen by the name of the
//! file, and once against `tripwarden-scan` itself.

#![cfg(windows)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use common::{Folder, probe, run};
use sha2::{Digest, Sha256};
use tripwarden_core::event::WinPath;
use tripwarden_core::file::{AnalysisOutcome, FileAnalysis};
use tripwarden_core::finding::Weight;
use tripwarden_intel::{Compile, Compiled};
use tripwarden_win::analyzer::Analyzer;
use tripwarden_win::rules_compiler::RulesCompiler;

/// The fake program with its rules file, and a folder for the files to analyze.
struct Setup {
    shared: Folder,
    files: Folder,
}

impl Setup {
    fn new() -> Self {
        let shared = Folder::shared();
        shared.copy(&probe());
        shared.file("rules.bin", b"rules");
        Self {
            shared,
            files: Folder::private(),
        }
    }

    fn analyzer(&self) -> Analyzer {
        Analyzer::new(
            self.shared.0.join("sandbox_probe.exe"),
            self.shared.0.join("rules.bin"),
        )
    }

    fn file(&self, name: &str, content: &[u8]) -> WinPath {
        path(&self.files.file(name, content))
    }
}

fn path(file: &Path) -> WinPath {
    WinPath::new(file.to_str().unwrap())
}

fn reason(analysis: &FileAnalysis) -> &str {
    match &analysis.outcome {
        AnalysisOutcome::NotAnalyzed { reason } => reason,
        AnalysisOutcome::Completed { .. } => panic!("completed: {analysis:?}"),
    }
}

/// The names of the rules matched; the fake program puts its process id in the name.
fn matched(analysis: &FileAnalysis) -> Vec<&str> {
    match &analysis.outcome {
        AnalysisOutcome::Completed { yara } => yara.iter().map(|m| m.rule.as_str()).collect(),
        AnalysisOutcome::NotAnalyzed { reason } => panic!("not analyzed: {reason}"),
    }
}

fn digest(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn a_good_answer_is_given_with_the_path_and_the_hash_of_the_caller() {
    let setup = Setup::new();
    let mut analyzer = setup.analyzer();
    let file = setup.file("good.bin", b"content");
    let analysis = analyzer.analyze(&file);
    assert_eq!(analysis.path.text, file.text);
    assert_eq!(analysis.sha256.unwrap().to_string(), digest(b"content"));
    assert_eq!(analysis.known, None);
    // The same program serves the next file.
    let other = setup.file("other.bin", &vec![7; 3 << 20]);
    let next = analyzer.analyze(&other);
    assert_eq!(next.sha256.unwrap().to_string(), digest(&vec![7; 3 << 20]));
    assert_eq!(matched(&analysis), matched(&next));
}

#[test]
fn a_program_that_ended_is_started_again() {
    let setup = Setup::new();
    let mut analyzer = setup.analyzer();
    let file = setup.file("once.bin", b"x");
    let first = analyzer.analyze(&file);
    thread::sleep(Duration::from_millis(500));
    let second = analyzer.analyze(&file);
    assert_ne!(matched(&first), matched(&second));

    // Still running when it is chosen for the next file, and gone without a word of it.
    let kept = analyzer.analyze(&setup.file("good.bin", b"x"));
    let next = setup.file("ending.bin", &vec![1; 1 << 20]);
    let third = analyzer.analyze(&next);
    assert_eq!(third.sha256.unwrap().to_string(), digest(&vec![1; 1 << 20]));
    assert_ne!(matched(&kept), matched(&third));
}

#[test]
fn a_file_that_ends_a_kept_program_counts_as_one_failure() {
    let setup = Setup::new();
    let mut analyzer = setup.analyzer();
    matched(&analyzer.analyze(&setup.file("good.bin", b"x")));
    for number in 0..2 {
        let file = setup.file(&format!("crash.{number}"), b"x");
        assert!(!reason(&analyzer.analyze(&file)).contains("later"));
        assert!(reason(&analyzer.analyze(&file)).contains("before"));
    }
    // Two failures: with each counted twice the program would now be left alone.
    matched(&analyzer.analyze(&setup.file("good.other", b"y")));
}

#[test]
fn wrong_answers_are_not_analyzed_and_the_file_is_not_tried_again() {
    for behaviour in [
        "wrong-id",
        "wrong-hash",
        "strong",
        "not-json",
        "extra",
        "crash",
        "flood",
    ] {
        let setup = Setup::new();
        let mut analyzer = setup.analyzer();
        let file = setup.file(&format!("{behaviour}.bin"), &vec![1; 1 << 20]);
        let begun = Instant::now();
        let analysis = analyzer.analyze(&file);
        assert!(begun.elapsed() < Duration::from_secs(10), "{behaviour}");
        assert_ne!(reason(&analysis), "", "{behaviour}");
        assert_eq!(analysis.path.text, file.text);
        let again = analyzer.analyze(&file);
        assert!(reason(&again).contains("before"), "{behaviour}: {again:?}");
        // A changed file is tried again.
        setup.file(&format!("{behaviour}.bin"), b"changed");
        let changed = analyzer.analyze(&file);
        assert!(
            !reason(&changed).contains("before"),
            "{behaviour}: {changed:?}"
        );
    }
}

/// Waits for the whole time given to one file.
fn times_out(name: &str, size: usize) {
    let setup = Setup::new();
    let mut analyzer = setup.analyzer();
    let file = setup.file(name, &vec![1; size]);
    let begun = Instant::now();
    let analysis = analyzer.analyze(&file);
    let elapsed = begun.elapsed();
    assert!(reason(&analysis).contains("too long"), "{analysis:?}");
    assert!(elapsed >= Duration::from_secs(14), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(60), "{elapsed:?}");
    assert!(reason(&analyzer.analyze(&file)).contains("before"));
}

#[test]
fn a_program_that_does_not_read_is_stopped() {
    // More than the pipe holds, so that writing blocks.
    times_out("never-read.bin", 8 << 20);
}

#[test]
fn a_program_that_does_not_answer_is_stopped() {
    times_out("no-answer.bin", 10);
}

#[test]
fn an_analysis_given_up_by_the_program_is_passed_on() {
    let setup = Setup::new();
    let mut analyzer = setup.analyzer();
    let file = setup.file("gave-up.bin", b"x");
    let analysis = analyzer.analyze(&file);
    assert_eq!(reason(&analysis), "The analysis took too long.");
    assert!(analysis.sha256.is_some());
    assert!(reason(&analyzer.analyze(&file)).contains("before"));
}

#[test]
fn after_three_failures_the_program_is_left_alone() {
    let setup = Setup::new();
    let mut analyzer = setup.analyzer();
    for number in 0..3 {
        let file = setup.file(&format!("crash.{number}"), b"x");
        assert!(!reason(&analyzer.analyze(&file)).contains("later"));
    }
    let good = setup.file("good.bin", b"x");
    assert!(reason(&analyzer.analyze(&good)).contains("later"));
    // New rules are a new start.
    setup.shared.file("rules.bin", b"other rules");
    matched(&analyzer.analyze(&good));
}

#[test]
fn rules_that_are_missing_or_unreadable_are_not_the_fault_of_the_file() {
    let setup = Setup::new();
    let file = setup.file("good.bin", b"x");
    let program = setup.shared.0.join("sandbox_probe.exe");

    let mut analyzer = Analyzer::new(&program, setup.shared.0.join("missing.bin"));
    assert!(reason(&analyzer.analyze(&file)).contains("rules file is missing"));

    // Not granted to the container.
    let private = setup.files.file("rules.bin", b"rules");
    let mut analyzer = Analyzer::new(&program, private);
    let analysis = analyzer.analyze(&file);
    assert!(reason(&analysis).contains("could not work"), "{analysis:?}");
    assert!(!reason(&analyzer.analyze(&file)).contains("before"));

    let mut analyzer = Analyzer::new(setup.shared.0.join("missing.exe"), private_rules(&setup));
    assert!(reason(&analyzer.analyze(&file)).contains("could not be started"));
}

fn private_rules(setup: &Setup) -> PathBuf {
    setup.shared.0.join("rules.bin")
}

#[test]
fn only_a_local_file_named_as_it_is_gets_opened() {
    let setup = Setup::new();
    let mut analyzer = setup.analyzer();
    let file = setup.files.file("good.bin", b"x");
    let link = setup.files.0.join("link.bin");
    let linked = std::os::windows::fs::symlink_file(&file, &link).is_ok();
    let mut refused = vec![
        WinPath::new(r"\\server.invalid\share\a.exe"),
        WinPath::new(r"\\?\UNC\server.invalid\share\a.exe"),
        WinPath::new(r"\\.\pipe\a"),
        WinPath::new("good.bin"),
        path(&setup.files.0),
        path(&setup.files.0.join("missing.bin")),
        // Windows would drop the dot and open another file.
        WinPath::new(format!("{}.", file.to_str().unwrap())),
        WinPath {
            text: file.to_str().unwrap().to_owned(),
            lossy: true,
        },
    ];
    if linked {
        refused.push(path(&link));
    }
    for path in refused {
        let analysis = analyzer.analyze(&path);
        assert_ne!(reason(&analysis), "", "{}", path.text);
        assert_eq!(analysis.sha256, None);
        assert_eq!(
            (analysis.path.text, analysis.path.lossy),
            (path.text, path.lossy)
        );
    }
    // A file that another program is writing is still read.
    let _writer = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
    matched(&analyzer.analyze(&path(&file)));
}

#[test]
fn a_file_kept_online_is_not_read() {
    let setup = Setup::new();
    let online = setup.file("online.bin", b"content");
    let marked = run(Command::new("attrib").args(["+O", &online.text]));
    assert!(marked.status.success());
    let analysis = setup.analyzer().analyze(&online);
    assert_eq!(
        reason(&analysis),
        "The content of the file is not on this PC."
    );
    let facts = tripwarden_win::file_facts::file_facts(Path::new(&online.text));
    assert_eq!((facts.sha256, facts.signature), (None, None));
}

#[test]
fn a_file_over_the_limit_is_not_sent() {
    let setup = Setup::new();
    let large = setup.files.0.join("large.bin");
    std::fs::File::create(&large)
        .unwrap()
        .set_len((64 << 20) + 1)
        .unwrap();
    let analysis = setup.analyzer().analyze(&path(&large));
    assert!(reason(&analysis).contains("larger"), "{analysis:?}");
}

/// Builds `tripwarden-scan` as it is now, and returns where it is.
fn scan_program() -> PathBuf {
    let mut build = Command::new(env!("CARGO"));
    build
        .args(["build", "--package", "tripwarden-scan", "--jobs", "8"])
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    if !cfg!(debug_assertions) {
        build.arg("--release");
    }
    let built = run(&mut build);
    assert!(built.status.success(), "{built:?}");
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    common::built(&format!("{profile}/tripwarden-scan.exe"))
}

#[test]
fn the_real_program_compiles_rules_in_the_sandbox_that_it_then_loads() {
    let shared = Folder::shared();
    let program = shared.copy(&scan_program());
    let target = shared.0.join("rules.compiled");
    let mut compiler = RulesCompiler::new(&program).unwrap();
    let rules = r#"
        rule marker { strings: $a = "inert.invalid" condition: $a }
        rule broken { condition: nope }
        "#;
    assert_eq!(
        compiler.compile(rules, &target).unwrap(),
        Compiled { rules: 1 }
    );
    let files = Folder::private();
    let file = path(&files.file("sample.txt", b"see inert.invalid"));
    let analysis = Analyzer::new(&program, &target).analyze(&file);
    assert_eq!(matched(&analysis), ["marker"]);
}

#[test]
fn the_real_program_matches_invented_rules_in_the_sandbox() {
    let shared = Folder::shared();
    let program = shared.copy(&scan_program());
    let source = shared.file(
        "rules.yar",
        br#"
        import "pe"
        rule marker { meta: score = 80 strings: $a = "inert.invalid" condition: $a }
        rule pattern { strings: $a = /invented[0-9]{4}text/ condition: $a }
        rule library { condition: pe.is_pe and pe.imports("kernel32.dll") }
        "#,
    );
    let rules = shared.0.join("rules.bin");
    let mut compile = Command::new(&program);
    compile.arg("--compile").arg(&source);
    let compiled = run(compile.arg("--output").arg(&rules));
    assert!(compiled.status.success(), "{compiled:?}");

    let files = Folder::private();
    let mut content = std::fs::read(probe()).unwrap();
    content.extend_from_slice(b"inert.invalid invented2026text");
    let file = path(&files.file("sample.bin", &content));

    let mut analyzer = Analyzer::new(&program, &rules);
    let begun = Instant::now();
    let analysis = analyzer.analyze(&file);
    let first = begun.elapsed();
    let begun = Instant::now();
    assert_eq!(analyzer.analyze(&file), analysis);
    let second = begun.elapsed();
    assert_eq!(matched(&analysis), ["marker", "library", "pattern"]);
    let AnalysisOutcome::Completed { yara } = &analysis.outcome else {
        unreachable!();
    };
    assert_eq!(yara[0].weight, Weight::Medium);
    assert_eq!(analysis.sha256.unwrap().to_string(), digest(&content));
    println!(
        "{} bytes: first {first:?}, again {second:?}, peak memory {:?}",
        content.len(),
        analyzer.peak_memory()
    );
}

#[test]
fn only_a_program_that_cannot_work_is_broken() {
    let setup = Setup::new();
    let program = setup.shared.0.join("sandbox_probe.exe");

    // A file that alone makes it fail says nothing of the program.
    let mut analyzer = setup.analyzer();
    for number in 0..3 {
        analyzer.analyze(&setup.file(&format!("crash.{number}"), b"x"));
    }
    assert!(!analyzer.broken());

    // Rules that the container may not read.
    let private = setup.files.file("rules.bin", b"rules");
    let mut unreadable = Analyzer::new(&program, private);
    let file = setup.file("good.bin", b"x");
    for _ in 0..3 {
        assert!(!unreadable.broken());
        unreadable.analyze(&file);
    }
    assert!(unreadable.broken());

    // A program that is not there, until new rules give it another chance.
    let rules = setup.shared.0.join("rules.bin");
    let mut missing = Analyzer::new(setup.shared.0.join("missing.exe"), rules);
    for _ in 0..3 {
        missing.analyze(&file);
    }
    assert!(missing.broken());
    setup.shared.file("rules.bin", b"other rules");
    missing.analyze(&file);
    assert!(!missing.broken());
}
