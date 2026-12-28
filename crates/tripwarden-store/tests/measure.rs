//! Time and size of a full store. Run with:
//!
//! ```text
//! cargo test --release -p tripwarden-store --test measure -- --ignored --nocapture
//! ```
//!
//! To measure memory, name an empty folder in `TRIPWARDEN_STORE_DIR`, run `a_full_store` to
//! fill it, then run the test binary on `opening_only` under `/usr/bin/time -l`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tripwarden_core::{
    Action, Clue, FileFacts, Finding, Level, ProcessKey, Program, RuleId, Sha256, Signature,
    Subject, Timestamp, Weight, WinPath,
};
use tripwarden_store::{MAX_FINDINGS, Store};

const NOW: Timestamp = Timestamp(1_800_000_000_000);

/// Three clues, two programs with long command lines, one file and two actions.
fn finding(id: u64) -> Finding {
    let process = ProcessKey {
        pid: 4000,
        started: NOW,
    };
    let path = WinPath::new(format!(r"C:\Users\user\AppData\Local\Temp\demo-{id}.exe"));
    let facts = FileFacts {
        real_path: None,
        path: path.clone(),
        sha256: Some(Sha256([0x5a; 32])),
        signature: Some(Signature::Unsigned),
        from_internet: Some(true),
        hidden: Some(false),
        unexamined: None,
    };
    let program = Program {
        command_omitted: 0,
        process,
        parent: None,
        image: Some(path.clone()),
        command_line: Some("demo.exe --inert ".repeat(30)),
        facts: Some(facts.clone()),
        suspected: false,
    };
    let clue = |rule| Clue {
        rule,
        weight: Weight::Medium,
        at: NOW,
        subject: Subject::Process(process),
        detail: Some("Demo.Test.Rule".to_owned()),
        change: None,
    };
    Finding {
        id,
        level: Level::High,
        clues: vec![
            clue(RuleId::UnsignedUnusualFolder),
            clue(RuleId::YaraMatch),
            clue(RuleId::SuspiciousPowershell),
        ],
        programs: vec![program.clone(), program],
        files: vec![facts],
        actions: vec![
            Action::TerminateProcess(process),
            Action::Quarantine {
                path,
                sha256: Sha256([0x5a; 32]),
            },
        ],
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

fn size(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

#[test]
#[ignore = "measurement"]
fn a_full_store() {
    let temporary = tempfile::tempdir().unwrap();
    let dir = std::env::var_os("TRIPWARDEN_STORE_DIR")
        .map_or_else(|| temporary.path().to_owned(), PathBuf::from);
    let count = u64::try_from(MAX_FINDINGS).unwrap();

    let (mut store, _) = Store::open(&dir, NOW).unwrap();
    let started = Instant::now();
    for id in 1..=count {
        store.save_finding(&finding(id), NOW).unwrap();
    }
    store.flush().unwrap();
    println!(
        "save {count} findings: {:?}, {} bytes",
        started.elapsed(),
        size(&dir)
    );

    // Updates until the file has been rewritten once.
    let mut slowest = Duration::ZERO;
    let mut id = 0;
    while dir.join("store-1.log").exists() {
        id = id % count + 1;
        let started = Instant::now();
        store.save_finding(&finding(id), NOW).unwrap();
        slowest = slowest.max(started.elapsed());
    }
    println!(
        "save that rewrites: {slowest:?}, {} bytes after",
        size(&dir)
    );
    drop(store);

    let started = Instant::now();
    let (store, problems) = Store::open(&dir, NOW).unwrap();
    println!("open: {:?}", started.elapsed());
    assert_eq!(problems, []);

    let started = Instant::now();
    for entry in store.findings(None, usize::MAX) {
        store.finding(entry.id).unwrap().unwrap();
    }
    println!("read {count} findings: {:?}", started.elapsed());
}

#[test]
#[ignore = "measurement"]
fn opening_only() {
    if let Some(dir) = std::env::var_os("TRIPWARDEN_STORE_DIR") {
        let (store, _) = Store::open(Path::new(&dir), NOW).unwrap();
        assert_eq!(store.findings(None, usize::MAX).len(), MAX_FINDINGS);
    }
}
