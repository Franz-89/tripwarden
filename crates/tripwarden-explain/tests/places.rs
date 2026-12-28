//! What the other places where a program can settle do to the reader.

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Browser, BrowserExtension, BrowserShortcut, Change,
    Clue, ExtensionSource, FileFacts, Finding, HostsEntry, Level, ProcessKey, Program, ProxyKind,
    ProxySetting, RuleId, Sha256, Subject, Timestamp, Unexamined, UserScope, Weight, WinPath,
};
use tripwarden_explain::{Context, Explanation, Language, explain, request_text};

fn say(subject: Subject, rule: RuleId, detail: Option<&str>, change: Change) -> [Explanation; 2] {
    say_with(subject, rule, detail, change, Vec::new())
}

fn say_with(
    subject: Subject,
    rule: RuleId,
    detail: Option<&str>,
    change: Change,
    files: Vec<FileFacts>,
) -> [Explanation; 2] {
    let finding = Finding {
        id: 1,
        level: Level::Review,
        clues: vec![Clue {
            rule,
            weight: Weight::Medium,
            at: Timestamp(1_700_000_000_000),
            subject,
            detail: detail.map(Into::into),
            change: Some(change),
        }],
        programs: Vec::new(),
        files,
        actions: Vec::new(),
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    };
    [Language::Italian, Language::English].map(|language| {
        explain(
            &finding,
            &Context {
                user_name: "giulia".into(),
                computer_name: "PC-DEMO".into(),
                now: Timestamp(1_700_000_100_000),
                utc_offset_minutes: 0,
                language,
            },
        )
    })
}

fn section(explanation: &Explanation, title: &str) -> Vec<(String, String)> {
    let section = explanation
        .details
        .iter()
        .find(|section| section.title == title)
        .unwrap_or_else(|| panic!("no section {title}: {:?}", explanation.details));
    section
        .lines
        .iter()
        .map(|line| (line.label.clone(), line.value.clone()))
        .collect()
}

fn owned(lines: &[(&str, &str)]) -> Vec<(String, String)> {
    lines
        .iter()
        .map(|(label, value)| (label.to_string(), value.to_string()))
        .collect()
}

#[test]
fn an_extension_installed_from_outside() {
    let extension = |source, url: Option<&str>| {
        Subject::Extension(BrowserExtension {
            scope: Default::default(),
            browser: Browser::Edge,
            id: "abcdefgh".into(),
            source,
            update_url: url.map(Into::into),
        })
    };
    let cases = [
        (
            ExtensionSource::Policy,
            Change::Added,
            "Una regola di quelle usate dalle aziende ha imposto a Edge l'estensione “abcdefgh”, su un PC che nessuna organizzazione gestisce: può leggere e cambiare le pagine che visiti.",
            "A rule of the kind companies use forced the extension “abcdefgh” into Edge, on a PC that no organisation manages: it can read and change the pages you visit.",
        ),
        (
            ExtensionSource::Policy,
            Change::Present,
            "Una regola di quelle usate dalle aziende impone a Edge l'estensione “abcdefgh”, su un PC che nessuna organizzazione gestisce: può leggere e cambiare le pagine che visiti.",
            "A rule of the kind companies use is forcing the extension “abcdefgh” into Edge, on a PC that no organisation manages: it can read and change the pages you visit.",
        ),
        (
            ExtensionSource::Registry,
            Change::Added,
            "A Edge è stata aggiunta dall'esterno l'estensione “abcdefgh”, che si aggiorna da un indirizzo diverso dal negozio del browser: può leggere e cambiare le pagine che visiti.",
            "The extension “abcdefgh” was added to Edge from outside, and updates itself from an address that is not the browser's store: it can read and change the pages you visit.",
        ),
        (
            ExtensionSource::File,
            Change::Present,
            "Edge ha l'estensione “abcdefgh”, aggiunta dall'esterno, che si aggiorna da un indirizzo diverso dal negozio del browser: può leggere e cambiare le pagine che visiti.",
            "Edge has the extension “abcdefgh”, added from outside, which updates itself from an address that is not the browser's store: it can read and change the pages you visit.",
        ),
    ];
    for (source, change, italian, english) in cases {
        let subject = extension(source, Some("https://ext.invalid/u"));
        let [it, en] = say(subject, RuleId::OutsideExtension, None, change);
        assert_eq!(it.summary, italian);
        assert_eq!(en.summary, english);
    }

    let subject = extension(ExtensionSource::Policy, Some("https://ext.invalid/u"));
    let [it, en] = say(subject, RuleId::OutsideExtension, None, Change::Added);
    assert_eq!(
        section(&en, "Browser extension"),
        owned(&[
            ("Browser", "Edge"),
            ("Identifier", "abcdefgh"),
            ("Installed by", "group policy"),
            ("Updates from", "https://ext.invalid/u"),
            ("Applies to", "the whole PC"),
        ])
    );
    assert_eq!(section(&it, "Estensione del browser").len(), 5);
}

const PROXY_PROGRAM: &str = r"C:\Users\giulia\AppData\Roaming\net\proxy.exe";

#[test]
fn a_proxy_on_this_pc() {
    let proxy = |kind| {
        Subject::Proxy(ProxySetting {
            scope: Default::default(),
            kind,
            value: "localhost:8080".into(),
            local_program: Some(WinPath::new(PROXY_PROGRAM)),
        })
    };
    let cases = [
        (
            ProxyKind::Server,
            Change::Added,
            "Il tuo browser è stato impostato per passare da un programma su questo PC, “proxy.exe”, che non risulta firmato: quel programma può vedere e cambiare quello che fai in rete.",
            "Your browser was set to go through a program on this PC, “proxy.exe”, for which no valid signature was found: that program can see and change what you do online.",
        ),
        (
            ProxyKind::Server,
            Change::Present,
            "Il tuo browser passa da un programma su questo PC, “proxy.exe”, che non risulta firmato: quel programma può vedere e cambiare quello che fai in rete.",
            "Your browser goes through a program on this PC, “proxy.exe”, for which no valid signature was found: that program can see and change what you do online.",
        ),
        (
            ProxyKind::Script,
            Change::Added,
            "Il tuo browser è stato impostato per farsi dire dove passare da uno script di un programma su questo PC, “proxy.exe”, che non risulta firmato: quel programma può mandare altrove quello che fai in rete.",
            "Your browser was set to take directions from a script of a program on this PC, “proxy.exe”, for which no valid signature was found: that program can reroute what you do online.",
        ),
        (
            ProxyKind::Script,
            Change::Present,
            "Il tuo browser si fa dire dove passare da uno script di un programma su questo PC, “proxy.exe”, che non risulta firmato: quel programma può mandare altrove quello che fai in rete.",
            "Your browser takes directions from a script of a program on this PC, “proxy.exe”, for which no valid signature was found: that program can reroute what you do online.",
        ),
    ];
    for (kind, change, italian, english) in cases {
        let [it, en] = say(proxy(kind), RuleId::UnsignedProxy, None, change);
        assert_eq!(it.summary, italian);
        assert_eq!(en.summary, english);
    }

    let [_, en] = say(
        proxy(ProxyKind::Script),
        RuleId::UnsignedProxy,
        None,
        Change::Added,
    );
    assert_eq!(
        section(&en, "Proxy"),
        owned(&[
            ("Kind", "automatic configuration script"),
            ("Setting", "localhost:8080"),
            (
                "Served by",
                r"C:\Users\[user]\AppData\Roaming\net\proxy.exe"
            ),
            ("Applies to", "the whole PC"),
        ])
    );
}

#[test]
fn a_line_of_the_hosts_file() {
    let line = |address: &str| {
        Subject::Hosts(HostsEntry {
            address: address.into(),
            host: "paypal.com".into(),
        })
    };
    let cases = [
        (
            "203.0.113.7",
            Change::Added,
            "Il file hosts di Windows è stato cambiato perché “paypal.com” porti a un altro indirizzo: aprendolo da questo PC puoi finire su un sito che non è quello vero.",
            "The Windows hosts file was changed so that “paypal.com” leads to another address: opening it from this PC you can end up on a site that is not the real one.",
        ),
        (
            "203.0.113.7",
            Change::Present,
            "Il file hosts di Windows fa portare “paypal.com” a un altro indirizzo: aprendolo da questo PC puoi finire su un sito che non è quello vero.",
            "The Windows hosts file makes “paypal.com” lead to another address: opening it from this PC you can end up on a site that is not the real one.",
        ),
        (
            "0.0.0.0",
            Change::Added,
            "Il file hosts di Windows è stato cambiato perché questo PC non raggiunga più “paypal.com”: protezione o aggiornamenti possono smettere di funzionare.",
            "The Windows hosts file was changed so that this PC no longer reaches “paypal.com”: protection or updates may stop working.",
        ),
        (
            "::1",
            Change::Present,
            "Il file hosts di Windows impedisce a questo PC di raggiungere “paypal.com”: protezione o aggiornamenti possono smettere di funzionare.",
            "The Windows hosts file keeps this PC from reaching “paypal.com”: protection or updates may stop working.",
        ),
    ];
    for (address, change, italian, english) in cases {
        let [it, en] = say(line(address), RuleId::HostsRedirect, None, change);
        assert_eq!(it.summary, italian);
        assert_eq!(en.summary, english);
    }

    let [it, en] = say(
        line("203.0.113.7"),
        RuleId::HostsRedirect,
        None,
        Change::Added,
    );
    assert_eq!(
        section(&en, "Line of the hosts file"),
        owned(&[("Name", "paypal.com"), ("Sent to", "203.0.113.7")])
    );
    assert_eq!(section(&it, "Riga del file hosts").len(), 2);
}

#[test]
fn a_shortcut_of_a_browser() {
    let shortcut = || {
        Subject::Shortcut(BrowserShortcut {
            scope: Default::default(),
            path: WinPath::new(r"C:\Users\giulia\Desktop\Google Chrome.lnk"),
            target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            arguments: "--no-sandbox http://x.invalid".into(),
        })
    };
    let cases = [
        (
            "--no-sandbox",
            Change::Added,
            "È stato creato o cambiato il collegamento “Google Chrome.lnk”, che apre il browser con un'opzione che ne toglie le difese o lo fa controllare da altri: “--no-sandbox”.",
            "The shortcut “Google Chrome.lnk” was created or changed to start the browser with an option that removes its defences or lets others control it: “--no-sandbox”.",
        ),
        (
            "--no-sandbox",
            Change::Present,
            "Il collegamento “Google Chrome.lnk” apre il browser con un'opzione che ne toglie le difese o lo fa controllare da altri: “--no-sandbox”.",
            "The shortcut “Google Chrome.lnk” starts the browser with an option that removes its defences or lets others control it: “--no-sandbox”.",
        ),
        (
            "http://x.invalid",
            Change::Added,
            "È stato creato o cambiato il collegamento “Google Chrome.lnk”, che insieme al browser apre l'indirizzo “http://x.invalid”.",
            "The shortcut “Google Chrome.lnk” was created or changed to open the address “http://x.invalid” along with the browser.",
        ),
        (
            "http://x.invalid",
            Change::Present,
            "Il collegamento “Google Chrome.lnk” insieme al browser apre l'indirizzo “http://x.invalid”.",
            "The shortcut “Google Chrome.lnk” opens the address “http://x.invalid” along with the browser.",
        ),
    ];
    for (reason, change, italian, english) in cases {
        let [it, en] = say(shortcut(), RuleId::BrowserShortcut, Some(reason), change);
        assert_eq!(it.summary, italian);
        assert_eq!(en.summary, english);
    }

    let [it, en] = say(
        shortcut(),
        RuleId::BrowserShortcut,
        Some("--no-sandbox"),
        Change::Added,
    );
    assert_eq!(
        section(&en, "Browser shortcut"),
        owned(&[
            ("Shortcut", r"C:\Users\[user]\Desktop\Google Chrome.lnk"),
            (
                "Program started",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe"
            ),
            ("Command", "--no-sandbox http://x.invalid"),
            ("Applies to", "the whole PC"),
        ])
    );
    assert_eq!(section(&it, "Collegamento del browser").len(), 4);
}

#[test]
fn a_secret_in_an_added_address_is_not_repeated() {
    let subject = Subject::Shortcut(BrowserShortcut {
        scope: Default::default(),
        path: WinPath::new(r"C:\Users\giulia\Desktop\a.lnk"),
        target: WinPath::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        arguments: String::new(),
    });
    for (address, secret) in [
        ("https://giulia:hunter2secret@x.invalid/", "hunter2secret"),
        (
            "http://x.invalid/?k=Zq8vN2pLxR7tYw4mB9sD1fGhJ3cK6aE0",
            "Zq8vN2pLxR7tYw4mB9sD1fGhJ3cK6aE0",
        ),
    ] {
        let detail = Some(address);
        let [_, en] = say(
            subject.clone(),
            RuleId::BrowserShortcut,
            detail,
            Change::Added,
        );
        assert!(!en.summary.contains(secret), "{}", en.summary);
    }
}

#[test]
fn whom_a_setting_is_for_is_said_without_naming_them() {
    const SID: &str = "S-1-5-21-1111-2222-3333-1001";
    let proxy = |scope| {
        Subject::Proxy(ProxySetting {
            scope,
            kind: ProxyKind::Server,
            value: "127.0.0.1:8080".into(),
            local_program: None,
        })
    };
    let cases = [
        (
            UserScope::User(SID.into()),
            ("Vale per", "un utente di questo PC"),
            ("Applies to", "one user of this PC"),
        ),
        (
            UserScope::Machine,
            ("Vale per", "tutto il PC"),
            ("Applies to", "the whole PC"),
        ),
    ];
    for (scope, italian, english) in cases {
        let [it, en] = say(proxy(scope), RuleId::UnsignedProxy, None, Change::Added);
        for (explanation, language, (label, value)) in [
            (it, Language::Italian, italian),
            (en, Language::English, english),
        ] {
            let lines = section(&explanation, "Proxy");
            assert!(lines.contains(&(label.into(), value.into())), "{lines:?}");
            let request = request_text(&explanation, language);
            assert!(request.contains(value), "{request}");
            let shown = format!("{explanation:?}{request}");
            assert!(!shown.contains("1111-2222"), "{shown}");
        }
    }
}

#[test]
fn closing_or_moving_away_a_proxy_program_warns_that_the_browser_stops() {
    let program = WinPath::new(r"C:\Users\giulia\AppData\Roaming\net\proxy.exe");
    let other = WinPath::new(r"C:\Users\giulia\Downloads\other.exe");
    let process = |pid| ProcessKey {
        pid,
        started: Timestamp(1_700_000_000_000),
    };
    let running = |pid, image: &WinPath| Program {
        command_omitted: 0,
        process: process(pid),
        parent: None,
        image: Some(image.clone()),
        command_line: None,
        facts: None,
        suspected: false,
    };
    let moved = |path: &WinPath| Action::Quarantine {
        path: path.clone(),
        sha256: Sha256([1; 32]),
    };
    let finding = Finding {
        id: 1,
        level: Level::Review,
        clues: vec![Clue {
            rule: RuleId::UnsignedProxy,
            weight: Weight::Medium,
            at: Timestamp(1_700_000_000_000),
            subject: Subject::Proxy(ProxySetting {
                scope: UserScope::Machine,
                kind: ProxyKind::Server,
                value: "127.0.0.1:8080".into(),
                // Windows ignores case.
                local_program: Some(WinPath::new(program.text.to_uppercase())),
            }),
            detail: None,
            change: Some(Change::Added),
        }],
        programs: vec![running(1, &program), running(2, &other)],
        files: Vec::new(),
        actions: vec![
            Action::TerminateProcess(process(1)),
            moved(&program),
            Action::TerminateProcess(process(2)),
            moved(&other),
        ],
        // Windows ignores case.
        proxy_programs: vec![WinPath::new(program.text.to_uppercase())],
        supersedes: Vec::new(),
    };
    for (language, warning) in [
        (Language::Italian, "Impostazioni > Rete e Internet > Proxy"),
        (Language::English, "Settings > Network & internet > Proxy"),
    ] {
        let context = Context {
            user_name: "giulia".into(),
            computer_name: "PC-DEMO".into(),
            now: Timestamp(1_700_000_100_000),
            utc_offset_minutes: 0,
            language,
        };
        let warned: Vec<bool> = explain(&finding, &context)
            .actions
            .iter()
            .map(|action| action.text.contains(warning))
            .collect();
        assert_eq!(warned, [true, true, false, false], "{language:?}");
    }
}

#[test]
fn the_warning_comes_from_the_finding_and_an_autostart_stops_the_browser_later() {
    let program = WinPath::new(r"C:\Users\giulia\AppData\Roaming\net\proxy.exe");
    let entry = AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Run".into(),
        name: "Net".into(),
        command: program.text.clone(),
        target: Some(program.clone()),
    };
    // No clue about a proxy: it was ignored, or gave a finding of its own.
    let finding = Finding {
        id: 1,
        level: Level::Review,
        clues: vec![Clue {
            rule: RuleId::KnownMalware,
            weight: Weight::Strong,
            at: Timestamp(1_700_000_000_000),
            subject: Subject::File(program.clone()),
            detail: None,
            change: None,
        }],
        programs: Vec::new(),
        files: Vec::new(),
        actions: vec![
            Action::Quarantine {
                path: program.clone(),
                sha256: Sha256([1; 32]),
            },
            Action::RemoveAutostart(entry),
        ],
        proxy_programs: vec![program],
        supersedes: Vec::new(),
    };
    for (language, now, later) in [
        (
            Language::Italian,
            "Il browser non andrà più in rete",
            "Dal prossimo avvio di Windows",
        ),
        (
            Language::English,
            "The browser will not reach the internet",
            "From the next start of Windows",
        ),
    ] {
        let context = Context {
            user_name: "giulia".into(),
            computer_name: "PC-DEMO".into(),
            now: Timestamp(1_700_000_100_000),
            utc_offset_minutes: 0,
            language,
        };
        let actions = explain(&finding, &context).actions;
        assert!(actions[0].text.contains(now), "{}", actions[0].text);
        assert!(!actions[0].text.contains(later), "{}", actions[0].text);
        assert!(actions[1].text.contains(later), "{}", actions[1].text);
    }
}

#[test]
fn a_folder_that_was_not_read_whole() {
    let folder = |reason| Subject::FolderUnread {
        location: WinPath::new("C:\\Users\\giulia\\Desk\u{202e}top"),
        reason,
    };
    for (reason, in_italian, in_english) in [
        (
            Unexamined::TooLarge,
            "riempita per nascondere",
            "filled to hide",
        ),
        (Unexamined::Held, "tenuta occupata", "kept busy"),
        (Unexamined::Unreadable, "fino in fondo", "to its end"),
    ] {
        let said = say(folder(reason), RuleId::UnreadFolder, None, Change::Added);
        let titles = ["Cartella", "Folder"];
        for ((said, words), title) in said.iter().zip([in_italian, in_english]).zip(titles) {
            assert!(said.summary.contains(words), "{}", said.summary);
            assert!(said.summary.contains("Desk"), "{}", said.summary);
            let lines = section(said, title);
            for text in [&said.summary, &lines[0].1] {
                assert!(!text.contains("giulia"), "{text}");
                assert!(!text.contains('\u{202e}'), "{text}");
            }
        }
    }
}
