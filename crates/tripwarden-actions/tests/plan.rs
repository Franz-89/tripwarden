use tripwarden_actions::{PlanError, Refusal, plan};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Clue, ExclusionKind, FileFacts, Finding, Level,
    ProcessKey, Program, RuleId, Sha256, Signature, Subject, Timestamp, Weight, WinPath,
};

const WINDOWS: &str = r"C:\Windows";
const HASH: Sha256 = Sha256([1; 32]);
const PATH: &str = r"C:\Users\user\Downloads\tool.exe";

fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        started: Timestamp(1_700_000_000_000),
    }
}

fn finding(actions: Vec<Action>) -> Finding {
    Finding {
        id: 42,
        level: Level::High,
        clues: Vec::new(),
        programs: Vec::new(),
        files: Vec::new(),
        actions,
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

fn facts(path: &str, sha256: Option<Sha256>, signature: Option<Signature>) -> FileFacts {
    FileFacts {
        real_path: None,
        path: WinPath::new(path),
        sha256,
        signature,
        from_internet: None,
        hidden: None,
        unexamined: None,
    }
}

fn unsigned(path: &str) -> FileFacts {
    facts(path, Some(HASH), Some(Signature::Unsigned))
}

fn program(pid: u32, image: Option<&str>) -> Program {
    Program {
        command_omitted: 0,
        process: key(pid),
        parent: None,
        image: image.map(WinPath::new),
        command_line: None,
        facts: None,
        suspected: false,
    }
}

fn quarantine(path: &str) -> Action {
    Action::Quarantine {
        path: WinPath::new(path),
        sha256: HASH,
    }
}

fn autostart(name: &str) -> Action {
    Action::RemoveAutostart(AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Software\Run".into(),
        name: name.into(),
        command: PATH.into(),
        target: Some(WinPath::new(PATH)),
    })
}

fn exclusion(value: &str) -> Action {
    Action::RemoveExclusion {
        kind: ExclusionKind::Path,
        value: value.into(),
    }
}

/// Plans every action of the finding and returns why each refused one was refused.
fn refusals(finding: &Finding) -> Vec<Refusal> {
    let all: Vec<usize> = (0..finding.actions.len()).collect();
    let plan = plan(finding, &all, WINDOWS).unwrap();
    assert_eq!(plan.steps().len() + plan.refused().len(), all.len());
    plan.refused()
        .iter()
        .map(|refused| refused.reason)
        .collect()
}

/// The verdict on quarantining `path`, with unsigned facts for exactly that path.
fn quarantine_of(path: &str) -> Vec<Refusal> {
    let mut finding = finding(vec![quarantine(path)]);
    finding.files.push(unsigned(path));
    refusals(&finding)
}

#[test]
fn steps_follow_a_fixed_order() {
    let mut finding = finding(vec![
        Action::EnableDefender,
        exclusion(r"C:\Users"),
        autostart("demo"),
        quarantine(PATH),
        Action::TerminateProcess(key(100)),
    ]);
    finding.programs.push(program(100, Some(PATH)));
    finding.files.push(unsigned(PATH));

    let plan = plan(&finding, &[0, 1, 2, 3, 4], WINDOWS).unwrap();

    let positions: Vec<&[usize]> = plan.steps().iter().map(|s| &s.positions[..]).collect();
    assert_eq!(positions, [[4], [3], [2], [1], [0]]);
    assert_eq!(plan.finding(), 42);
    assert!(plan.refused().is_empty());
}

#[test]
fn only_the_chosen_actions_are_planned() {
    let finding = finding(vec![exclusion(r"C:\a"), exclusion(r"C:\b")]);
    let plan = plan(&finding, &[1], WINDOWS).unwrap();
    assert_eq!(plan.steps().len(), 1);
    assert_eq!(plan.steps()[0].action, exclusion(r"C:\b"));
}

#[test]
fn equal_actions_become_one_step_that_remembers_every_position() {
    let mut finding = finding(vec![
        quarantine(PATH),
        autostart("demo"),
        exclusion(r"C:\Users\user"),
        quarantine(&PATH.to_uppercase()),
        autostart("DEMO"),
        exclusion("c:/users/user"),
        exclusion(r"C:\Users\other"),
    ]);
    finding.files.push(unsigned(PATH));

    let plan = plan(&finding, &[6, 5, 4, 3, 2, 1, 0, 0], WINDOWS).unwrap();

    let positions: Vec<&[usize]> = plan.steps().iter().map(|s| &s.positions[..]).collect();
    assert_eq!(positions, [&[0, 3][..], &[1, 4][..], &[2, 5][..], &[6][..]]);
}

#[test]
fn choosing_nothing_gives_an_empty_plan() {
    let plan = plan(&finding(vec![Action::EnableDefender]), &[], WINDOWS).unwrap();
    assert!(plan.steps().is_empty() && plan.refused().is_empty());
}

#[test]
fn an_unknown_position_refuses_the_whole_plan() {
    let finding = finding(vec![Action::EnableDefender]);
    for wrong in [1, usize::MAX] {
        assert_eq!(
            plan(&finding, &[0, wrong], WINDOWS),
            Err(PlanError::UnknownPosition(wrong))
        );
    }
}

#[test]
fn a_windows_folder_that_cannot_protect_anything_is_rejected() {
    let finding = finding(vec![Action::EnableDefender]);
    for folder in [
        "",
        r"\",
        "C:",
        r"C:\",
        "Windows",
        r"C:Windows",
        r"\Windows",
        r"%windir%",
        r"\\server\share\Windows",
        r"C:\Windows\..",
        r"C:\\Windows",
    ] {
        assert_eq!(
            plan(&finding, &[0], folder),
            Err(PlanError::InvalidWindowsFolder),
            "{folder:?}"
        );
    }
    assert!(plan(&finding, &[0], "D:/Windows/").is_ok());
}

#[test]
fn a_file_with_a_known_signature_outside_windows_can_be_quarantined() {
    for signature in [
        Signature::Unsigned,
        Signature::Invalid,
        Signature::Trusted {
            signer: "Example".into(),
        },
    ] {
        let mut finding = finding(vec![quarantine(PATH)]);
        finding
            .files
            .push(facts(&PATH.to_uppercase(), Some(HASH), Some(signature)));
        assert_eq!(refusals(&finding), []);
    }
}

#[test]
fn facts_may_come_from_a_program_instead_of_a_file() {
    let mut finding = finding(vec![quarantine(PATH)]);
    let mut running = program(100, Some(PATH));
    running.facts = Some(unsigned(PATH));
    finding.programs.push(running);
    assert_eq!(refusals(&finding), []);
}

#[test]
fn quarantine_needs_facts_about_the_same_content_of_the_same_file() {
    let other_hash = Some(Sha256([2; 32]));
    let unsigned_signature = Some(Signature::Unsigned);
    for files in [
        vec![],
        vec![unsigned(r"C:\Users\user\other.exe")],
        vec![facts(PATH, other_hash, unsigned_signature.clone())],
        vec![facts(PATH, None, unsigned_signature)],
    ] {
        let mut finding = finding(vec![quarantine(PATH)]);
        finding.files = files;
        assert_eq!(refusals(&finding), [Refusal::UnknownFile]);
    }
}

#[test]
fn the_most_prudent_of_contradicting_facts_wins() {
    for (other, reason) in [
        (
            facts(PATH, Some(HASH), Some(Signature::Microsoft)),
            Refusal::MicrosoftSigned,
        ),
        (
            facts(PATH, None, Some(Signature::Microsoft)),
            Refusal::MicrosoftSigned,
        ),
        (facts(PATH, Some(HASH), None), Refusal::UnknownSignature),
        (facts(PATH, None, None), Refusal::UnknownSignature),
    ] {
        for first in [true, false] {
            let mut finding = finding(vec![quarantine(PATH)]);
            finding.files.push(unsigned(PATH));
            finding.files.insert(usize::from(!first), other.clone());
            assert_eq!(refusals(&finding), [reason]);
        }
    }
}

#[test]
fn facts_about_another_content_do_not_matter() {
    let mut finding = finding(vec![quarantine(PATH)]);
    finding.files.push(unsigned(PATH));
    finding.files.push(facts(
        PATH,
        Some(Sha256([2; 32])),
        Some(Signature::Microsoft),
    ));
    assert_eq!(refusals(&finding), []);
}

#[test]
fn a_lossy_path_is_never_quarantined() {
    let path = WinPath {
        text: PATH.into(),
        lossy: true,
    };
    let mut finding = finding(vec![Action::Quarantine {
        path: path.clone(),
        sha256: HASH,
    }]);
    finding.files.push(FileFacts {
        path,
        ..unsigned(PATH)
    });
    assert_eq!(refusals(&finding), [Refusal::LossyPath]);
}

#[test]
fn nothing_in_windows_is_quarantined() {
    for path in [
        r"C:\Windows\System32\tool.exe",
        r"c:\WINDOWS\Temp\tool.exe",
        "C:/Windows/tool.exe",
    ] {
        assert_eq!(quarantine_of(path), [Refusal::InWindows], "{path}");
    }
    assert_eq!(quarantine_of(r"C:\Windows.old\tool.exe"), []);
}

#[test]
fn a_path_that_might_mean_windows_is_never_quarantined() {
    for path in [
        r"C:\Users\..\Windows\tool.exe",
        r"C:\.\Windows\tool.exe",
        r"C:\\Windows\tool.exe",
        r"C:\Windows\\tool.exe",
        r"\Windows\tool.exe",
        r"Windows\tool.exe",
        r"C:Windows\tool.exe",
        r"%windir%\tool.exe",
        r"\??\C:\Windows\tool.exe",
        r"\SystemRoot\tool.exe",
        r"\\?\C:\Windows\tool.exe",
        r"\\.\C:\Windows\tool.exe",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\tool.exe",
        r"\\localhost\c$\Windows\tool.exe",
        r"\\127.0.0.1\ADMIN$\tool.exe",
        r"\\server\share",
        r"C:\Windows.\tool.exe",
        "C:\\Windows \\tool.exe",
        r"C:\Windows::$INDEX_ALLOCATION\tool.exe",
        r"C:\Users\user\tool.exe:stream",
        r"C:\Window?\tool.exe",
        "C:\\Users\\user\\tool\0.exe",
        r"C:\Users\user\",
        r"C:\",
        "",
    ] {
        assert_eq!(quarantine_of(path), [Refusal::AmbiguousPath], "{path:?}");
    }
}

#[test]
fn ordinary_paths_outside_windows_are_accepted() {
    for path in [
        r"D:\tools\tool.exe",
        r"\\server\share\folder\tool.exe",
        "C:/Users/user/a ~ b/.hidden/tool.exe",
        // Such a name must not be a way to stay out of quarantine.
        r"C:\Users\user\a~1.exe",
        r"C:\Users\LONGNA~1\tool.exe",
    ] {
        assert_eq!(quarantine_of(path), [], "{path}");
    }
}

#[test]
fn the_file_of_a_suspect_is_left_alone() {
    let mut suspect = program(100, Some(PATH));
    suspect.suspected = true;
    suspect.facts = Some(unsigned(PATH));
    let mut finding = finding(vec![quarantine(PATH)]);
    finding.programs.push(suspect);
    assert_eq!(refusals(&finding), [Refusal::Suspected]);

    // Another clue names the same file: it no longer depends on the suspicion.
    finding.files.push(unsigned(PATH));
    assert_eq!(refusals(&finding), []);
    finding.files.clear();

    let mut cited = program(101, Some(PATH));
    cited.facts = Some(unsigned(PATH));
    finding.programs.push(cited);
    assert_eq!(refusals(&finding), []);
}

/// A finding that ties the content to be quarantined to a suspect only.
fn suspected_content() -> Finding {
    let mut suspect = program(100, Some(PATH));
    suspect.suspected = true;
    suspect.facts = Some(unsigned(PATH));
    let mut finding = finding(vec![quarantine(PATH)]);
    finding.programs.push(suspect);
    finding
}

#[test]
fn only_the_same_content_lifts_the_suspicion_from_a_file() {
    let earlier = facts(PATH, Some(Sha256([2; 32])), Some(Signature::Unsigned));
    let unread = facts(PATH, None, Some(Signature::Unsigned));

    // What is known about another or an unread content says nothing about this one.
    for other in [&earlier, &unread] {
        let mut finding = suspected_content();
        finding.files.push(other.clone());
        assert_eq!(refusals(&finding), [Refusal::Suspected], "{other:?}");
    }
    // The same goes for a program that is not suspected.
    for other in [Some(earlier.clone()), Some(unread), None] {
        let mut finding = suspected_content();
        let mut cited = program(101, Some(PATH));
        cited.facts = other;
        finding.programs.push(cited);
        assert_eq!(refusals(&finding), [Refusal::Suspected]);
    }
    // A suspect that ran an earlier content does not hold back this one, which `files` knows.
    let mut finding = suspected_content();
    finding.programs[0].facts = Some(earlier);
    finding.files.push(unsigned(PATH));
    assert_eq!(refusals(&finding), []);
}

#[test]
fn a_clue_about_the_path_lifts_the_suspicion_whatever_the_content() {
    // A clue names a path and no content: it is evidence against whatever is there.
    let mut entry = AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Software\Run".into(),
        name: "demo".into(),
        command: PATH.into(),
        target: Some(WinPath::new(PATH)),
    };
    let clue = |subject| Clue {
        rule: RuleId::KnownMalware,
        weight: Weight::Strong,
        at: Timestamp(1),
        subject,
        detail: None,
        change: None,
    };
    for subject in [
        Subject::File(WinPath::new(PATH)),
        Subject::Autostart(entry.clone()),
    ] {
        let mut finding = suspected_content();
        finding.clues.push(clue(subject));
        assert_eq!(refusals(&finding), []);
    }
    // An entry that starts something else is no evidence about this file.
    entry.target = Some(WinPath::new(r"C:\Users\user\other.exe"));
    let mut finding = suspected_content();
    finding.clues.push(clue(Subject::Autostart(entry)));
    assert_eq!(refusals(&finding), [Refusal::Suspected]);
}

/// The verdict on terminating pid `pid` running `image`.
fn terminate(pid: u32, image: Option<&str>) -> Vec<Refusal> {
    let mut finding = finding(vec![Action::TerminateProcess(key(pid))]);
    finding.programs.push(program(pid, image));
    refusals(&finding)
}

#[test]
fn critical_processes_are_never_terminated() {
    for name in [
        "System", "smss", "csrss", "wininit", "services", "lsass", "winlogon", "svchost",
    ] {
        for path in [
            format!(r"C:\Windows\System32\{name}.exe"),
            format!(r"c:\windows\{}", name.to_uppercase()),
        ] {
            assert_eq!(
                terminate(100, Some(&path)),
                [Refusal::CriticalProcess],
                "{path}"
            );
        }
    }
}

#[test]
fn a_critical_name_at_an_ambiguous_path_counts_as_critical() {
    for path in [
        "System",
        "lsass.exe",
        r"\SystemRoot\System32\smss.exe",
        r"\??\C:\Windows\System32\winlogon.exe",
        r"\\?\C:\Windows\System32\csrss.exe",
        r"C:\Users\..\Windows\System32\services.exe",
        r"C:\Windows\System32\lsass.exe.",
        r"C:\Windows\System32\lsass.exe::$DATA",
        r"C:lsass.exe",
    ] {
        assert_eq!(
            terminate(100, Some(path)),
            [Refusal::CriticalProcess],
            "{path}"
        );
    }
}

#[test]
fn the_idle_and_system_process_ids_are_never_terminated() {
    for pid in [0, 4] {
        assert_eq!(terminate(pid, Some(PATH)), [Refusal::CriticalProcess]);
    }
}

#[test]
fn other_processes_can_be_terminated() {
    for path in [
        PATH,
        r"C:\Users\user\lsass.exe",
        r"C:\Users\LONGNA~1\lsass.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    ] {
        assert_eq!(terminate(100, Some(path)), [], "{path}");
    }
}

#[test]
fn processes_that_start_other_programs_are_never_terminated() {
    for name in [
        "explorer",
        "taskhostw",
        "userinit",
        "sihost",
        "dwm",
        "RuntimeBroker",
        "WmiPrvSE",
        "conhost",
        "fontdrvhost",
        "spoolsv",
        "ctfmon",
    ] {
        for image in [
            format!(r"C:\Windows\System32\{name}.exe"),
            format!(r"c:\windows\{}.EXE", name.to_uppercase()),
            format!("{name}.exe"),
        ] {
            assert_eq!(
                terminate(100, Some(&image)),
                [Refusal::SystemComponent],
                "{image}"
            );
        }
        // A fake one elsewhere can still be stopped.
        assert_eq!(
            terminate(100, Some(&format!(r"C:\Users\user\{name}.exe"))),
            [],
            "{name}"
        );
    }
}

#[test]
fn a_process_of_unknown_program_is_not_terminated() {
    assert_eq!(terminate(100, None), [Refusal::UnknownProcess]);
    assert_eq!(
        refusals(&finding(vec![Action::TerminateProcess(key(100))])),
        [Refusal::UnknownProcess]
    );
}

#[test]
fn a_suspect_is_not_terminated() {
    let mut suspect = program(100, Some(PATH));
    suspect.suspected = true;
    let mut finding = finding(vec![Action::TerminateProcess(key(100))]);
    finding.programs = vec![program(100, Some(PATH)), suspect];
    assert_eq!(refusals(&finding), [Refusal::Suspected]);
}

#[test]
fn a_refused_action_does_not_stop_the_others() {
    let finding = finding(vec![
        Action::TerminateProcess(key(100)),
        Action::EnableDefender,
    ]);
    let plan = plan(&finding, &[0, 1], WINDOWS).unwrap();
    assert_eq!(plan.steps().len(), 1);
    assert_eq!(plan.refused()[0].position, 0);
}

#[test]
fn a_file_behind_a_link_is_judged_by_both_its_paths() {
    const REAL: &str = r"D:\Store\tool.exe";
    let behind = |path: &str, real: &str| FileFacts {
        real_path: Some(Box::new(WinPath::new(real))),
        ..unsigned(path)
    };
    // What the event saw, where the file is, and the clue that names it.
    let with = |facts: FileFacts| {
        let mut finding = finding(vec![quarantine(REAL)]);
        finding.files.push(facts);
        refusals(&finding)
    };
    assert_eq!(with(behind(PATH, REAL)), []);
    // The facts of the path itself say that its file is elsewhere.
    assert_eq!(
        with(behind(REAL, r"D:\Other\tool.exe")),
        [Refusal::UnknownFile]
    );
    assert_eq!(
        with(behind(r"C:\Windows\Temp\tool.exe", REAL)),
        [Refusal::InWindows]
    );
    let microsoft = FileFacts {
        signature: Some(Signature::Microsoft),
        ..behind(PATH, REAL)
    };
    assert_eq!(with(microsoft), [Refusal::MicrosoftSigned]);

    // The file of a suspect, until a clue names it by the path it was seen by.
    let mut suspected = program(100, Some(PATH));
    suspected.suspected = true;
    suspected.facts = Some(behind(PATH, REAL));
    let mut finding = finding(vec![quarantine(REAL)]);
    finding.programs.push(suspected);
    assert_eq!(refusals(&finding), [Refusal::Suspected]);
    finding.clues.push(Clue {
        rule: RuleId::KnownMalware,
        weight: Weight::Strong,
        at: Timestamp(0),
        subject: Subject::File(WinPath::new(PATH)),
        detail: None,
        change: None,
    });
    assert_eq!(refusals(&finding), []);
}

#[test]
fn a_critical_process_run_through_a_link_is_not_terminated() {
    for (real, expected) in [
        (
            r"C:\Windows\System32\lsass.exe",
            vec![Refusal::CriticalProcess],
        ),
        (r"D:\Store\lsass.exe", vec![]),
    ] {
        let link = r"C:\Users\user\Links\lsass.exe";
        let mut run = program(100, Some(link));
        run.facts = Some(FileFacts {
            real_path: Some(Box::new(WinPath::new(real))),
            ..unsigned(link)
        });
        let mut finding = finding(vec![Action::TerminateProcess(key(100))]);
        finding.programs.push(run);
        assert_eq!(refusals(&finding), expected, "{real}");
    }
}
