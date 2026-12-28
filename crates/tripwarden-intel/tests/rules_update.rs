mod common;

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Cursor, Write};
use std::path::Path;

use common::{Folder, repeat_header};
use tripwarden_core::Timestamp;
use tripwarden_intel::{
    Compile, CompileError, Compiled, CurrentError, DownloadError, Fetch, PackageError, RULES_URL,
    RulesError, RulesUpdate, RulesUpdater, current_rules,
};
use zip::write::{FullFileOptions, SimpleFileOptions};
use zip::{CompressionMethod, ZipWriter};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const START: i64 = 1_800_000_000_000;
const NAME: &str = "packages/core/yara-rules-core.yar";
/// Present in every rule of the fake packages: it must never reach a file.
const MARKER: &str = "PIECE-OF-THE-RULES-TEXT";

fn rules(count: usize) -> String {
    (0..count)
        .map(|i| format!("rule r{i} {{ condition: false }} // {MARKER}\n"))
        .collect()
}

/// A zip with these entries, not compressed: a copy of it on disk would show the text.
fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in entries {
        if name.ends_with('/') {
            zip.add_directory(name.trim_end_matches('/'), stored)
                .unwrap();
        } else {
            zip.start_file(*name, stored).unwrap();
            zip.write_all(content).unwrap();
        }
    }
    zip.finish().unwrap().into_inner()
}

/// The package as published: the folder, then the rules.
fn package(count: usize) -> Vec<u8> {
    zip_of(&[("packages/core/", b""), (NAME, rules(count).as_bytes())])
}

/// Fails if any file in `folder` holds a piece of the text.
fn no_text_in(folder: &Path) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        assert!(
            !bytes
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes()),
            "the text is in {}",
            path.display()
        );
    }
}

/// The folder as it would be found if the program stopped now.
fn snapshot(folder: &Path) -> Folder {
    let copy = Folder::new();
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), copy.path().join(entry.file_name())).unwrap();
    }
    copy
}

/// Answers with the bytes it is given, then ends as told.
struct Site<'a> {
    folder: &'a Path,
    answers: VecDeque<(Vec<u8>, Result<(), DownloadError>)>,
    calls: usize,
    stopped: Option<Folder>,
}

impl<'a> Site<'a> {
    fn new(folder: &'a Folder) -> Self {
        Self {
            folder: folder.path(),
            answers: VecDeque::new(),
            calls: 0,
            stopped: None,
        }
    }

    fn serves(mut self, body: Vec<u8>) -> Self {
        self.answers.push_back((body, Ok(())));
        self
    }

    fn fails(mut self, body: Vec<u8>, error: DownloadError) -> Self {
        self.answers.push_back((body, Err(error)));
        self
    }
}

impl Fetch for Site<'_> {
    fn fetch(&mut self, url: &str, out: &mut dyn Write) -> Result<(), DownloadError> {
        assert_eq!(url, RULES_URL);
        self.calls += 1;
        let (body, end) = self.answers.pop_front().expect("unexpected download");
        // In two pieces, so that the folder is also looked at halfway.
        let (first, second) = body.split_at(body.len() / 2);
        out.write_all(first).map_err(DownloadError::Write)?;
        no_text_in(self.folder);
        self.stopped = Some(snapshot(self.folder));
        out.write_all(second).map_err(DownloadError::Write)?;
        no_text_in(self.folder);
        end
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Behaviour {
    Works,
    Refuses,
    WritesNothing,
    WritesAnEmptyFile,
    FailsHalfway,
    WritesTooMuch,
    BlocksTheManifest,
}

struct Compiler {
    version: &'static str,
    behaviour: Behaviour,
    calls: usize,
    stopped: Option<Folder>,
}

impl Compiler {
    fn new() -> Self {
        Self {
            version: "one",
            behaviour: Behaviour::Works,
            calls: 0,
            stopped: None,
        }
    }

    fn that(behaviour: Behaviour) -> Self {
        Self {
            behaviour,
            ..Self::new()
        }
    }

    fn version(version: &'static str) -> Self {
        Self {
            version,
            ..Self::new()
        }
    }
}

impl Compile for Compiler {
    fn version(&self) -> String {
        self.version.to_owned()
    }

    fn compile(&mut self, rules: &str, target: &Path) -> Result<Compiled, CompileError> {
        self.calls += 1;
        let folder = target.parent().unwrap();
        assert!(!target.exists(), "the target must be a new file");
        no_text_in(folder);
        let count = rules.lines().count() as u64;
        match self.behaviour {
            Behaviour::Refuses => return Err(CompileError::NoRules),
            Behaviour::WritesNothing => {}
            Behaviour::WritesAnEmptyFile => fs::write(target, "").unwrap(),
            Behaviour::WritesTooMuch => {
                let file = fs::File::create(target).unwrap();
                file.set_len((256 << 20) + 1).unwrap();
            }
            Behaviour::BlocksTheManifest => {
                fs::write(target, "compiled").unwrap();
                fs::create_dir(folder.join("yara-rules.manifest.tmp")).unwrap();
            }
            Behaviour::Works | Behaviour::FailsHalfway => {
                // The real compiler writes under a provisional name first.
                let mut provisional = target.as_os_str().to_owned();
                provisional.push(".tmp");
                fs::write(&provisional, "half").unwrap();
                fs::write(target, format!("{} compiled {count} rules", self.version)).unwrap();
                no_text_in(folder);
                self.stopped = Some(snapshot(folder));
                if self.behaviour == Behaviour::FailsHalfway {
                    return Err(CompileError::Failed);
                }
                fs::remove_file(provisional).unwrap();
            }
        }
        Ok(Compiled { rules: count })
    }
}

fn run(
    folder: &Folder,
    now: i64,
    site: &mut Site,
    compiler: &mut Compiler,
) -> Result<RulesUpdate, RulesError> {
    // A new updater each time, as after a restart.
    RulesUpdater::new(folder.path().to_path_buf()).update(Timestamp(now), site, compiler)
}

/// One update with a compiler that works, which must download.
fn serve(folder: &Folder, now: i64, body: Vec<u8>) -> Result<RulesUpdate, RulesError> {
    let mut site = Site::new(folder).serves(body);
    let result = run(folder, now, &mut site, &mut Compiler::new());
    assert_eq!(site.calls, 1, "{result:?}");
    result
}

fn installed(result: Result<RulesUpdate, RulesError>) -> u64 {
    match result {
        Ok(RulesUpdate::Installed(rules)) => rules.rules,
        other => panic!("{other:?}"),
    }
}

/// The compiled file in use and its content.
fn in_use(folder: &Folder) -> (String, String) {
    let current = current_rules(folder.path()).unwrap().unwrap();
    let name = current.path.file_name().unwrap().to_str().unwrap();
    (name.to_owned(), fs::read_to_string(&current.path).unwrap())
}

fn compiled_files(folder: &Folder) -> Vec<String> {
    let mut files = folder.files();
    files.retain(|name| name.contains(".compiled"));
    files
}

#[test]
fn installs_the_rules_without_writing_their_text() {
    let folder = Folder::new();
    assert!(current_rules(folder.path()).unwrap().is_none());
    assert_eq!(installed(serve(&folder, START, package(1000))), 1000);

    let current = current_rules(folder.path()).unwrap().unwrap();
    assert_eq!(current.rules, 1000);
    assert_eq!(current.created, Timestamp(START));
    assert_eq!(
        in_use(&folder),
        (
            "yara-rules-20270115-080000000.compiled".to_owned(),
            "one compiled 1000 rules".to_owned()
        )
    );
    assert_eq!(
        folder.files(),
        [
            "yara-rules-20270115-080000000.compiled",
            "yara-rules.manifest",
            "yara-update.txt",
        ]
    );
    no_text_in(folder.path());
}

#[test]
fn a_missing_folder_holds_no_rules_and_is_created() {
    let parent = Folder::new();
    let path = parent.path().join("rules");
    assert!(current_rules(&path).unwrap().is_none());
    let mut site = Site::new(&parent).serves(package(1000));
    site.folder = &path;
    let result =
        RulesUpdater::new(path.clone()).update(Timestamp(START), &mut site, &mut Compiler::new());
    assert_eq!(installed(result), 1000);
}

#[test]
fn waits_a_day_after_data_and_an_hour_without_across_restarts() {
    let cut = || Err(DownloadError::Network(io::ErrorKind::NotConnected));
    let attempts: [(Vec<u8>, Result<(), DownloadError>, i64); 4] = [
        (package(1000), Ok(()), DAY),
        // The network may only not be up yet.
        (Vec::new(), cut(), HOUR),
        (package(1000), cut(), DAY),
        (b"not a zip".to_vec(), Ok(()), DAY),
    ];
    for (body, end, wait) in attempts {
        let folder = Folder::new();
        let mut site = Site::new(&folder);
        site.answers.push_back((body, end));
        let _ = run(&folder, START, &mut site, &mut Compiler::new());
        for now in [START, START + HOUR - 1, START + wait - 1] {
            let result = run(&folder, now, &mut Site::new(&folder), &mut Compiler::new());
            assert!(
                matches!(result, Ok(RulesUpdate::NotDue { next }) if next.0 == START + wait),
                "{result:?}"
            );
        }
        let _ = serve(&folder, START + wait, package(1000));
    }
}

#[test]
fn the_time_is_recorded_before_downloading() {
    let folder = Folder::new();
    let mut site = Site::new(&folder).serves(package(1000));
    run(&folder, START, &mut site, &mut Compiler::new()).unwrap();
    // A crash during the download does not cause a loop.
    let stopped = site.stopped.unwrap();
    let result = run(
        &stopped,
        START + HOUR,
        &mut Site::new(&stopped),
        &mut Compiler::new(),
    );
    assert!(
        matches!(result, Ok(RulesUpdate::NotDue { .. })),
        "{result:?}"
    );
}

#[test]
fn a_clock_jumping_back_and_forth_does_not_cause_more_attempts() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();
    let not_due = |now| {
        let result = run(&folder, now, &mut Site::new(&folder), &mut Compiler::new());
        assert!(
            matches!(result, Ok(RulesUpdate::NotDue { .. })),
            "{result:?}"
        );
    };
    // Back a year: nothing now, and the wait starts again from the new time, not from the old one.
    let back = START - 365 * DAY;
    not_due(back);
    not_due(back + DAY - 1);
    serve(&folder, back + DAY, package(1000)).unwrap();
    // Back again, by little more than the wait.
    not_due(back - HOUR);
    not_due(back + DAY - HOUR - 1);
    serve(&folder, back + DAY - HOUR, package(1000)).unwrap();
}

#[test]
fn a_damaged_timing_file_counts_as_never_and_an_unwritable_one_stops() {
    for damaged in ["", "soon", "1", &"9".repeat(500)] {
        let folder = Folder::new();
        fs::write(folder.path().join("yara-update.txt"), damaged).unwrap();
        serve(&folder, START, package(1000)).unwrap();
    }
    let folder = Folder::new();
    fs::create_dir(folder.path().join("yara-update.tmp")).unwrap();
    let mut site = Site::new(&folder);
    let result = run(&folder, START, &mut site, &mut Compiler::new());
    assert!(matches!(result, Err(RulesError::Io(_))), "{result:?}");
}

#[test]
fn the_same_package_is_not_compiled_again() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();
    let before = in_use(&folder);
    let mut site = Site::new(&folder).serves(package(1000));
    let mut compiler = Compiler::new();
    let result = run(&folder, START + DAY, &mut site, &mut compiler);
    assert!(
        matches!(result, Ok(RulesUpdate::Unchanged { rules: 1000 })),
        "{result:?}"
    );
    assert_eq!(compiler.calls, 0);
    assert_eq!(in_use(&folder), before);
}

#[test]
fn a_damaged_or_missing_compiled_file_is_reported_and_rebuilt() {
    let damage: [fn(&Path); 4] = [
        // Same length, other content.
        |path| fs::write(path, "one compiled 1000 rulez").unwrap(),
        |path| fs::write(path, "one compiled").unwrap(),
        |path| fs::write(path, "one compiled 1000 rules and more").unwrap(),
        |path| fs::remove_file(path).unwrap(),
    ];
    for harm in damage {
        let folder = Folder::new();
        serve(&folder, START, package(1000)).unwrap();
        harm(&current_rules(folder.path()).unwrap().unwrap().path);
        let result = current_rules(folder.path());
        assert!(matches!(result, Err(CurrentError::Damaged)), "{result:?}");
        assert_eq!(installed(serve(&folder, START + DAY, package(1000))), 1000);
        assert_eq!(in_use(&folder).1, "one compiled 1000 rules");
    }
}

#[test]
fn a_damaged_manifest_is_reported_and_rebuilt() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();
    let manifest = folder.path().join("yara-rules.manifest");
    let good = fs::read_to_string(&manifest).unwrap();
    // An exact copy, so that only its name speaks against it.
    let used = in_use(&folder).0;
    fs::copy(folder.path().join(&used), folder.path().join("copy")).unwrap();
    let elsewhere = good.replace(&used, "copy");
    let other_version = good.replace("tripwarden-rules 1", "tripwarden-rules 2");
    for damaged in [
        String::new(),
        "nonsense".to_owned(),
        good[..good.len() - 1].to_owned(),
        good[..good.len() / 2].to_owned(),
        format!("{good}more\n"),
        format!("{good}{}", " ".repeat(2000)),
        elsewhere,
        other_version,
    ] {
        assert_ne!(damaged, good);
        fs::write(&manifest, &damaged).unwrap();
        let result = current_rules(folder.path());
        assert!(
            matches!(result, Err(CurrentError::Damaged)),
            "{damaged:?}: {result:?}"
        );
    }
    assert_eq!(installed(serve(&folder, START + DAY, package(1000))), 1000);
    assert!(current_rules(folder.path()).unwrap().is_some());
}

#[test]
fn a_new_compiler_compiles_the_same_package_at_once_and_only_once() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();

    let mut site = Site::new(&folder).serves(package(1000));
    let result = run(
        &folder,
        START + HOUR,
        &mut site,
        &mut Compiler::version("two"),
    );
    assert_eq!(installed(result), 1000);
    assert_eq!(in_use(&folder).1, "two compiled 1000 rules");
    let result = run(
        &folder,
        START + 2 * HOUR,
        &mut Site::new(&folder),
        &mut Compiler::version("two"),
    );
    assert!(
        matches!(result, Ok(RulesUpdate::NotDue { .. })),
        "{result:?}"
    );

    // A compiler that fails does not get a second early attempt.
    let mut site = Site::new(&folder).serves(package(1000));
    let mut broken = Compiler {
        behaviour: Behaviour::Refuses,
        ..Compiler::version("three")
    };
    let result = run(&folder, START + 3 * HOUR, &mut site, &mut broken);
    assert!(matches!(result, Err(RulesError::Compile(_))), "{result:?}");
    let result = run(
        &folder,
        START + 4 * HOUR,
        &mut Site::new(&folder),
        &mut broken,
    );
    assert!(
        matches!(result, Ok(RulesUpdate::NotDue { .. })),
        "{result:?}"
    );
    assert_eq!(in_use(&folder).1, "two compiled 1000 rules");
}

#[test]
fn a_failed_download_keeps_the_rules_and_says_why() {
    type Check = fn(&RulesError) -> bool;
    let cases: [(DownloadError, Check); 5] = [
        (DownloadError::Rejected, |e| {
            matches!(e, RulesError::Refused)
        }),
        (
            DownloadError::RateLimited {
                retry_after_seconds: Some(5),
            },
            |e| matches!(e, RulesError::RateLimited),
        ),
        (DownloadError::Status(503), |e| {
            matches!(e, RulesError::Status(503))
        }),
        (DownloadError::Network(io::ErrorKind::TimedOut), |e| {
            matches!(e, RulesError::Network(io::ErrorKind::TimedOut))
        }),
        (
            DownloadError::Write(io::ErrorKind::BrokenPipe.into()),
            |e| matches!(e, RulesError::Io(_)),
        ),
    ];
    for (error, expected) in cases {
        let folder = Folder::new();
        serve(&folder, START, package(1000)).unwrap();
        let before = in_use(&folder);
        // A whole package arrives, and still the failure counts.
        let mut site = Site::new(&folder).fails(package(1200), error);
        let result = run(&folder, START + DAY, &mut site, &mut Compiler::new());
        assert!(matches!(&result, Err(e) if expected(e)), "{result:?}");
        assert_eq!(in_use(&folder), before);
    }
}

#[test]
fn the_compressed_package_is_bounded_while_it_arrives() {
    /// Sends one byte more than allowed, and does not mind the refusal.
    struct Endless(usize);

    impl Fetch for Endless {
        fn fetch(&mut self, _: &str, out: &mut dyn Write) -> Result<(), DownloadError> {
            let block = vec![0; 1 << 20];
            for _ in 0..32 {
                out.write_all(&block).unwrap();
                self.0 += block.len();
            }
            assert!(out.write_all(b"x").is_err());
            Ok(())
        }
    }

    let folder = Folder::new();
    let mut site = Endless(0);
    let result = RulesUpdater::new(folder.path().to_path_buf()).update(
        Timestamp(START),
        &mut site,
        &mut Compiler::new(),
    );
    assert!(matches!(result, Err(RulesError::TooLarge)), "{result:?}");
    assert_eq!(site.0, 32 << 20);
    assert_eq!(folder.files(), ["yara-update.txt"]);
}

/// The one-entry-at-a-time writer refuses a repeated name, so it is patched in afterwards.
fn twice_the_same_name() -> Vec<u8> {
    let text = rules(1000);
    let other = NAME.replace(".yar", ".yaz");
    let mut zip = zip_of(&[(NAME, text.as_bytes()), (&other, text.as_bytes())]);
    for at in 0..zip.len() - other.len() {
        if zip[at..].starts_with(other.as_bytes()) {
            zip[at..at + other.len()].copy_from_slice(NAME.as_bytes());
        }
    }
    zip
}

#[test]
fn refuses_packages_that_are_not_as_published() {
    use PackageError::{
        Duplicate, Empty, Missing, NotAFile, NotAPackage, NotText, TooLarge, Truncated,
    };
    let text = rules(1000);
    let good = package(1000);

    let mut wrong_crc = good.clone();
    let at = good
        .windows(MARKER.len())
        .position(|window| window == MARKER.as_bytes())
        .unwrap();
    wrong_crc[at] ^= 1;

    let mut link = zip_of(&[(NAME, text.as_bytes())]);
    let header = link.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    // Made on Unix, whatever system runs this.
    link[header + 5] = 3;
    // The Unix file type, in the external attributes of the directory header.
    link[header + 38..header + 42].copy_from_slice(&(0o120_644_u32 << 16).to_le_bytes());

    let many: Vec<String> = (0..64).map(|i| format!("extra-{i}")).collect();
    let mut crowd: Vec<(&str, &[u8])> = many.iter().map(|name| (name.as_str(), &b""[..])).collect();
    crowd.push((NAME, text.as_bytes()));

    let mut not_utf8 = text.clone().into_bytes();
    not_utf8.push(0xff);

    let one = zip_of(&[(NAME, text.as_bytes())]);
    let cases: Vec<(&str, Vec<u8>, PackageError)> = vec![
        ("nothing", Vec::new(), Empty),
        ("an empty file", zip_of(&[(NAME, b"")]), Empty),
        ("cut at the end", good[..good.len() - 1].to_vec(), Truncated),
        (
            "cut in the middle",
            good[..good.len() / 2].to_vec(),
            Truncated,
        ),
        ("a web page", b"<html>sorry</html>".repeat(10), Truncated),
        ("wrong checksum", wrong_crc, NotAPackage),
        ("no entry", zip_of(&[]), NotAPackage),
        (
            "other names",
            zip_of(&[
                ("yara-rules-core.yar", text.as_bytes()),
                ("packages/full/yara-rules-full.yar", text.as_bytes()),
                ("Packages/core/yara-rules-core.yar", text.as_bytes()),
                ("./packages/core/yara-rules-core.yar", text.as_bytes()),
            ]),
            Missing,
        ),
        ("twice", twice_the_same_name(), Duplicate),
        (
            "the same header twice",
            repeat_header(&one, 2, 2),
            Duplicate,
        ),
        (
            "renamed by its extra field",
            renamed_by_its_extra_field(),
            NotAPackage,
        ),
        ("a folder", zip_of(&[(&format!("{NAME}/"), b"")]), Missing),
        ("a link", link, NotAFile),
        ("too many entries", zip_of(&crowd), NotAPackage),
        ("not text", zip_of(&[(NAME, &not_utf8)]), NotText),
        (
            "too long a text",
            deflated(&vec![b'a'; (128 << 20) + 1]),
            TooLarge,
        ),
    ];
    for (what, body, expected) in cases {
        let folder = Folder::new();
        serve(&folder, START, package(1000)).unwrap();
        let before = in_use(&folder);
        let result = serve(&folder, START + DAY, body);
        assert!(
            matches!(&result, Err(RulesError::Package(error)) if *error == expected),
            "{what}: {result:?}"
        );
        assert_eq!(in_use(&folder), before, "{what}");
        assert_eq!(compiled_files(&folder).len(), 1, "{what}");
    }
}

/// Two entries, the second of which carries in its extra field, as its Unicode name, the name of
/// the first: the zip library keeps a single entry for the two.
fn renamed_by_its_extra_field() -> Vec<u8> {
    let other = "packages/core/other.yar";
    let mut extra = vec![1];
    extra.extend(crc32(other.as_bytes()).to_le_bytes());
    extra.extend(NAME.as_bytes());
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file(NAME, SimpleFileOptions::default()).unwrap();
    zip.write_all(rules(1000).as_bytes()).unwrap();
    let mut options = FullFileOptions::default();
    // Under another number, as the writer refuses to write this field itself.
    options.add_extra_field(0x9999, extra, true).unwrap();
    zip.start_file(other, options).unwrap();
    zip.write_all(rules(1001).as_bytes()).unwrap();
    let mut zip = zip.finish().unwrap().into_inner();
    let at = zip.windows(2).rposition(|w| w == [0x99, 0x99]).unwrap();
    zip[at..at + 2].copy_from_slice(&0x7075_u16.to_le_bytes());
    zip
}

fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
        })
    })
}

fn deflated(content: &[u8]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file(NAME, SimpleFileOptions::default()).unwrap();
    zip.write_all(content).unwrap();
    zip.finish().unwrap().into_inner()
}

#[test]
fn refuses_too_few_rules() {
    let folder = Folder::new();
    let result = serve(&folder, START, package(999));
    assert!(
        matches!(result, Err(RulesError::TooFewRules { found: 999 })),
        "{result:?}"
    );
    assert!(current_rules(folder.path()).unwrap().is_none());
    assert_eq!(folder.files(), ["yara-update.txt"]);
}

#[test]
fn refuses_less_than_half_of_the_previous_rules() {
    let folder = Folder::new();
    serve(&folder, START, package(3000)).unwrap();
    let before = in_use(&folder);
    let result = serve(&folder, START + DAY, package(1499));
    assert!(
        matches!(
            result,
            Err(RulesError::MuchSmaller {
                previous: 3000,
                found: 1499
            })
        ),
        "{result:?}"
    );
    assert_eq!(in_use(&folder), before);
    assert_eq!(compiled_files(&folder).len(), 1);
    assert_eq!(
        installed(serve(&folder, START + 2 * DAY, package(1500))),
        1500
    );
}

#[test]
fn a_compiler_that_does_not_deliver_keeps_the_previous_rules() {
    for behaviour in [
        Behaviour::Refuses,
        Behaviour::WritesNothing,
        Behaviour::WritesAnEmptyFile,
        Behaviour::FailsHalfway,
        Behaviour::WritesTooMuch,
    ] {
        let folder = Folder::new();
        serve(&folder, START, package(1000)).unwrap();
        let before = in_use(&folder);
        let mut site = Site::new(&folder).serves(package(1100));
        let result = run(
            &folder,
            START + DAY,
            &mut site,
            &mut Compiler::that(behaviour),
        );
        match behaviour {
            Behaviour::WritesNothing | Behaviour::WritesAnEmptyFile | Behaviour::WritesTooMuch => {
                assert!(
                    matches!(result, Err(RulesError::NoCompiledFile)),
                    "{result:?}"
                );
            }
            _ => assert!(matches!(result, Err(RulesError::Compile(_))), "{result:?}"),
        }
        assert_eq!(in_use(&folder), before);
        assert_eq!(compiled_files(&folder), [before.0]);
    }
}

#[test]
fn a_stop_at_any_point_keeps_the_old_rules_and_the_next_attempt_cleans_up() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();
    let old = in_use(&folder);
    let mut site = Site::new(&folder).serves(package(1100));
    let mut compiler = Compiler::new();
    run(&folder, START + DAY, &mut site, &mut compiler).unwrap();

    // Stopped while downloading, and after compiling but before the manifest was replaced.
    let downloading = site.stopped.unwrap();
    let compiled = compiler.stopped.unwrap();
    // Stopped while the new manifest was being written.
    let writing = snapshot(compiled.path());
    fs::write(writing.path().join("yara-rules.manifest.tmp"), "half").unwrap();

    for (stopped, leftovers) in [(downloading, 1), (compiled, 3), (writing, 3)] {
        assert_eq!(in_use(&stopped), old);
        assert_eq!(compiled_files(&stopped).len(), leftovers);
        assert_eq!(
            installed(serve(&stopped, START + 2 * DAY, package(1100))),
            1100
        );
        // The one that was in use goes at the attempt after: it may still be being read.
        let new = in_use(&stopped).0;
        assert_eq!(compiled_files(&stopped), [old.0.clone(), new]);
        assert!(!stopped.files().iter().any(|name| name.ends_with(".tmp")));
    }
}

#[test]
fn removes_only_its_own_leftovers_and_never_the_file_in_use() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();
    let used = in_use(&folder).0;
    let others = [
        "malware-20270101-000000000.twidx",
        "yara-rules-notes.compiled",
        "yara-rules-20270101-000000000.compiled.bak",
    ];
    let leftovers = [
        // Newer than the one in use: names say nothing about which file is valid.
        "yara-rules-20991231-235959999.compiled",
        "yara-rules-20200101-000000000.compiled",
        "yara-rules-20200101-000000000.compiled.tmp",
        "yara-rules.manifest.tmp",
    ];
    for name in others.iter().chain(&leftovers) {
        fs::write(folder.path().join(name), "x").unwrap();
    }
    serve(&folder, START + DAY, package(1000)).unwrap();
    let files = folder.files();
    assert!(others.iter().all(|name| files.iter().any(|f| f == name)));
    assert!(!leftovers.iter().any(|name| files.iter().any(|f| f == name)));
    assert_eq!(in_use(&folder).0, used);
}

#[test]
fn never_writes_over_a_file_that_exists() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();
    // The clock is back at the time of the file in use.
    let mut site = Site::new(&folder).serves(package(1100));
    let mut compiler = Compiler::version("two");
    let result = run(&folder, START, &mut site, &mut compiler);
    assert_eq!(installed(result), 1100);
    assert_eq!(in_use(&folder).0, "yara-rules-20270115-080000001.compiled");
    assert_eq!(compiled_files(&folder).len(), 2);
}

#[test]
fn a_manifest_that_cannot_be_written_keeps_the_previous_rules() {
    let folder = Folder::new();
    serve(&folder, START, package(1000)).unwrap();
    let before = in_use(&folder);
    let mut site = Site::new(&folder).serves(package(1100));
    let mut compiler = Compiler::that(Behaviour::BlocksTheManifest);
    let result = run(&folder, START + DAY, &mut site, &mut compiler);
    assert!(matches!(result, Err(RulesError::Io(_))), "{result:?}");
    assert_eq!(in_use(&folder), before);
    assert_eq!(compiled_files(&folder), [before.0]);
}
