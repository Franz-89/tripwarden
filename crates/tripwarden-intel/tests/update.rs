mod common;

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};

use common::{Folder, fake, text};
use tripwarden_core::Timestamp;
use tripwarden_intel::{
    ApiKey, Download, DownloadError, HashIndex, ListError, ListUrl, Update, UpdateError, Updater,
    open_latest, remove_old,
};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const START: i64 = 1_800_000_000_000;
const SECRET: &str = "Very-Secret_Key123";

/// One answer of the fake site: the bytes it sends, then how the download ends.
type Answer = (String, Result<(), DownloadError>);

#[derive(Default)]
struct Site {
    answers: VecDeque<Answer>,
    calls: usize,
}

impl Download for Site {
    fn download(&mut self, url: &ListUrl, out: &mut dyn Write) -> Result<(), DownloadError> {
        assert!(
            url.expose()
                .starts_with("https://mb-api.abuse.ch/v2/files/exports/")
        );
        assert!(url.expose().ends_with("/sha256_full.txt.zip"));
        self.calls += 1;
        let (body, end) = self.answers.pop_front().expect("unexpected download");
        out.write_all(body.as_bytes())
            .map_err(DownloadError::Write)?;
        end
    }
}

fn site(answers: impl IntoIterator<Item = Answer>) -> Site {
    Site {
        answers: answers.into_iter().collect(),
        calls: 0,
    }
}

fn list(hashes: u64) -> Answer {
    (text(0..hashes), Ok(()))
}

fn fails(error: DownloadError) -> Answer {
    (String::new(), Err(error))
}

fn offline() -> Answer {
    fails(DownloadError::Network(io::ErrorKind::NotConnected))
}

fn key() -> ApiKey {
    ApiKey::new(SECRET).unwrap()
}

fn run(
    updater: &mut Updater,
    now: i64,
    current: Option<&HashIndex>,
    site: &mut Site,
) -> Result<Update, UpdateError> {
    updater.update(Timestamp(now), Some(&key()), current, site)
}

fn installed(result: Result<Update, UpdateError>) -> HashIndex {
    match result {
        Ok(Update::Installed { index, .. }) => index,
        other => panic!("{other:?}"),
    }
}

fn next(result: Result<Update, UpdateError>) -> i64 {
    match result {
        Ok(Update::NotDue { next }) => next.0,
        other => panic!("{other:?}"),
    }
}

/// A new updater each time, as after a restart: when may the next download happen?
fn scheduled(folder: &Folder, now: i64) -> i64 {
    next(run(
        &mut Updater::new(folder.path().into()),
        now,
        None,
        &mut Site::default(),
    ))
}

fn indexes(folder: &Folder) -> Vec<String> {
    let mut files = folder.files();
    files.retain(|name| name.ends_with(".twidx"));
    files
}

fn no_temporaries(folder: &Folder) {
    assert!(
        !folder.files().iter().any(|name| name.ends_with(".tmp")),
        "{:?}",
        folder.files()
    );
}

#[test]
fn accepts_only_plain_keys() {
    assert!(ApiKey::new("  abc-DEF_123\n").is_ok());
    assert!(ApiKey::new(&"a".repeat(128)).is_ok());
    for bad in [
        "",
        "   ",
        "a/b",
        "a?b",
        "a b",
        "a%2F",
        "é",
        &"a".repeat(129),
    ] {
        assert!(ApiKey::new(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn installs_the_list_and_counts_what_it_left_out() {
    let folder = Folder::new();
    let path = folder.path().join("not-yet-there");
    let mut body = text(0..200);
    body.push_str(&text(0..1));
    body.push_str("nonsense\n");
    let result = run(
        &mut Updater::new(path.clone()),
        START,
        None,
        &mut site([(body, Ok(()))]),
    );
    let Ok(Update::Installed {
        index,
        skipped,
        duplicates,
    }) = result
    else {
        panic!("{result:?}");
    };
    assert_eq!((index.len(), skipped, duplicates), (200, 1, 1));
    assert!(index.contains(&fake(7)).unwrap());
    assert_eq!(index.created(), Timestamp(START));
    assert_eq!(index.path().parent(), Some(path.as_path()));
    assert!(!fs::read_dir(&path).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")
    }));
}

#[test]
fn downloads_once_a_day_across_restarts() {
    let folder = Folder::new();
    let mut site = site([list(10), list(10)]);
    installed(run(
        &mut Updater::new(folder.path().into()),
        START,
        None,
        &mut site,
    ));
    assert_eq!(scheduled(&folder, START + DAY - 1), START + DAY);
    installed(run(
        &mut Updater::new(folder.path().into()),
        START + DAY,
        None,
        &mut site,
    ));
    assert_eq!(site.calls, 2);
}

#[test]
fn a_missing_key_downloads_nothing_and_blocks_nothing() {
    let folder = Folder::new();
    let mut updater = Updater::new(folder.path().into());
    let mut site = site([list(10)]);
    let result = updater.update(Timestamp(START), None, None, &mut site);
    assert!(matches!(result, Err(UpdateError::MissingKey)), "{result:?}");
    assert_eq!(site.calls, 0);
    installed(run(&mut updater, START, None, &mut site));
}

#[test]
fn a_rejected_key_is_not_sent_again_but_a_new_one_is() {
    let folder = Folder::new();
    let mut updater = Updater::new(folder.path().into());
    // The error text the site sends along with the refusal does not count as a download.
    let mut site = site([
        ("{\"error\":1}".into(), Err(DownloadError::Rejected)),
        list(10),
    ]);
    for now in [START, START + 2 * DAY] {
        let result = run(&mut updater, now, None, &mut site);
        assert!(
            matches!(result, Err(UpdateError::KeyRejected)),
            "{result:?}"
        );
    }
    assert_eq!(site.calls, 1);
    let other = ApiKey::new("another").unwrap();
    installed(updater.update(Timestamp(START), Some(&other), None, &mut site));
    no_temporaries(&folder);
}

#[test]
fn retries_an_hour_after_failing_without_data() {
    for answer in [offline(), fails(DownloadError::Status(503))] {
        let folder = Folder::new();
        let result = run(
            &mut Updater::new(folder.path().into()),
            START,
            None,
            &mut site([answer]),
        );
        assert!(
            matches!(
                result,
                Err(UpdateError::Network(io::ErrorKind::NotConnected) | UpdateError::Status(503))
            ),
            "{result:?}"
        );
        assert_eq!(scheduled(&folder, START), START + HOUR);
        no_temporaries(&folder);
    }
}

#[test]
fn waits_as_long_as_the_site_asks_within_bounds() {
    for (seconds, wait) in [
        (None, HOUR),
        (Some(5), HOUR),
        (Some(7200), 2 * HOUR),
        (Some(u64::MAX), 48 * HOUR),
    ] {
        let folder = Folder::new();
        let result = run(
            &mut Updater::new(folder.path().into()),
            START,
            None,
            &mut site([fails(DownloadError::RateLimited {
                retry_after_seconds: seconds,
            })]),
        );
        let Err(UpdateError::RateLimited { next }) = result else {
            panic!("{result:?}");
        };
        assert_eq!(next.0, START + wait);
        assert_eq!(scheduled(&folder, START), START + wait);
    }
}

#[test]
fn an_interrupted_download_counts_for_the_day_and_keeps_the_old_index() {
    let folder = Folder::new();
    let mut updater = Updater::new(folder.path().into());
    let mut site = site([
        list(100),
        (
            text(0..100),
            Err(DownloadError::Network(io::ErrorKind::ConnectionReset)),
        ),
    ]);
    let old = installed(run(&mut updater, START, None, &mut site));
    let result = run(&mut updater, START + DAY, Some(&old), &mut site);
    assert!(matches!(result, Err(UpdateError::Network(_))), "{result:?}");
    assert_eq!(scheduled(&folder, START + DAY), START + 2 * DAY);
    assert_eq!(indexes(&folder).len(), 1);
    no_temporaries(&folder);
}

#[test]
fn a_bad_list_keeps_the_old_index() {
    let whole = text(0..100);
    for body in [String::new(), whole[..whole.len() - 30].into()] {
        let folder = Folder::new();
        let mut updater = Updater::new(folder.path().into());
        let empty = body.is_empty();
        let mut site = site([list(100), (body, Ok(()))]);
        let old = installed(run(&mut updater, START, None, &mut site));
        let result = run(&mut updater, START + DAY, Some(&old), &mut site);
        assert!(
            matches!(
                result,
                Err(UpdateError::List(ListError::Empty | ListError::Truncated))
            ),
            "{result:?}"
        );
        // Nothing received does not count against the site's limit.
        let wait = if empty { HOUR } else { DAY };
        assert_eq!(scheduled(&folder, START + DAY), START + DAY + wait);
        assert!(old.contains(&fake(1)).unwrap());
        assert_eq!(indexes(&folder).len(), 1);
        no_temporaries(&folder);
    }
}

#[test]
fn a_much_smaller_list_is_suspicious_and_keeps_the_old_index() {
    let folder = Folder::new();
    let mut updater = Updater::new(folder.path().into());
    let mut site = site([list(100), list(49), list(50)]);
    let old = installed(run(&mut updater, START, None, &mut site));
    let result = run(&mut updater, START + DAY, Some(&old), &mut site);
    assert!(
        matches!(
            result,
            Err(UpdateError::MuchSmaller {
                previous: 100,
                found: 49
            })
        ),
        "{result:?}"
    );
    assert_eq!(indexes(&folder).len(), 1);
    assert_eq!(scheduled(&folder, START + DAY), START + 2 * DAY);
    let half = installed(run(&mut updater, START + 2 * DAY, Some(&old), &mut site));
    assert_eq!(half.len(), 50);
}

/// A final name is what makes a file the index in use after a restart, so a list still to be judged
/// must not ask for one: here every name it could get is taken, and naming it first would fail.
#[test]
fn a_suspicious_list_is_judged_before_it_is_given_a_name() {
    let folder = Folder::new();
    let mut updater = Updater::new(folder.path().into());
    let mut site = site([list(100), list(49)]);
    let old = installed(run(&mut updater, START, None, &mut site));
    // START + DAY is 2027-01-16 08:00:00 UTC.
    for millis in 0..1000 {
        let name = format!("malware-20270116-080000{millis:03}.twidx");
        fs::create_dir(folder.path().join(name)).unwrap();
    }
    let result = run(&mut updater, START + DAY, Some(&old), &mut site);
    assert!(
        matches!(result, Err(UpdateError::MuchSmaller { .. })),
        "{result:?}"
    );
    no_temporaries(&folder);
}

#[test]
fn a_clock_moved_back_does_not_block_updates() {
    let folder = Folder::new();
    let mut updater = Updater::new(folder.path().into());
    let mut site = site([list(10), list(11)]);
    let ahead = installed(run(&mut updater, START + 30 * DAY, None, &mut site));
    let new = installed(run(&mut updater, START, Some(&ahead), &mut site));
    // The new index must still be the one chosen at the next start.
    let latest = open_latest(folder.path()).unwrap().index.unwrap();
    assert_eq!(latest.path(), new.path());
    assert_eq!(latest.len(), 11);
}

#[test]
fn an_unreadable_timing_file_counts_as_never() {
    for content in ["", "not a number", "\u{0}\u{0}", "99999999999999999999999"] {
        let folder = Folder::new();
        fs::write(folder.path().join("malware-update.txt"), content).unwrap();
        installed(run(
            &mut Updater::new(folder.path().into()),
            START,
            None,
            &mut site([list(3)]),
        ));
    }
}

/// The record is one number: a file that grew past that is not read whole, nor believed.
#[test]
fn only_the_beginning_of_the_timing_file_is_read() {
    let folder = Folder::new();
    let content = format!("{:>65}", START + HOUR);
    fs::write(folder.path().join("malware-update.txt"), content).unwrap();
    installed(run(
        &mut Updater::new(folder.path().into()),
        START,
        None,
        &mut site([list(3)]),
    ));
}

#[test]
fn does_not_download_if_the_time_cannot_be_recorded() {
    let folder = Folder::new();
    fs::create_dir(folder.path().join("malware-update.tmp")).unwrap();
    let mut site = Site::default();
    let result = run(
        &mut Updater::new(folder.path().into()),
        START,
        None,
        &mut site,
    );
    assert!(matches!(result, Err(UpdateError::Io(_))), "{result:?}");
    assert_eq!(site.calls, 0);
}

#[test]
fn a_full_disk_is_an_io_error() {
    let folder = Folder::new();
    let result = run(
        &mut Updater::new(folder.path().into()),
        START,
        None,
        &mut site([(
            text(0..5),
            Err(DownloadError::Write(io::Error::new(
                io::ErrorKind::StorageFull,
                SECRET,
            ))),
        )]),
    );
    let Err(UpdateError::Io(error)) = &result else {
        panic!("{result:?}");
    };
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    // Whatever the caller put in the error is dropped.
    assert!(!format!("{error} {error:?}").contains(SECRET));
    no_temporaries(&folder);
}

#[test]
fn opens_the_newest_valid_index() {
    let folder = Folder::new();
    let latest = open_latest(&folder.path().join("missing")).unwrap();
    assert!(latest.index.is_none() && latest.rejected.is_empty());

    let mut updater = Updater::new(folder.path().into());
    let mut site = site([list(10), list(20)]);
    let old = installed(run(&mut updater, START, None, &mut site));
    let new = installed(run(&mut updater, START + DAY, Some(&old), &mut site));
    let newest = open_latest(folder.path()).unwrap();
    assert_eq!(newest.index.unwrap().path(), new.path());
    assert!(newest.rejected.is_empty());

    let broken = new.path().to_path_buf();
    drop(new);
    fs::write(&broken, "damaged").unwrap();
    // Names that are not exactly an index are not looked at.
    fs::write(
        folder.path().join("malware-99999999-999999999.twidx.bak"),
        "x",
    )
    .unwrap();
    fs::write(folder.path().join("malware-zzz.twidx"), "x").unwrap();
    let latest = open_latest(folder.path()).unwrap();
    assert_eq!(latest.index.unwrap().path(), old.path());
    assert_eq!(latest.rejected.len(), 1);
    assert_eq!(latest.rejected[0].0, broken);
}

#[test]
fn removes_only_old_indexes_and_leftovers() {
    let folder = Folder::new();
    let keep = installed(run(
        &mut Updater::new(folder.path().into()),
        START,
        None,
        &mut site([list(10)]),
    ));
    let removed = [
        "malware-20000101-000000000.twidx",
        "malware-build-12-0.tmp",
        "malware-build-12-0-63.tmp",
        "malware-download-12-0.tmp",
        "malware-update.tmp",
    ];
    let kept = [
        "malware-99990101-000000000.twidx",
        "malware-20000101-000000000.twidx.bak",
        "malware-2000.twidx",
        "malware-notes.tmp",
        "malware-build-x-0.tmp",
        "notes.tmp",
        "settings.json",
    ];
    for name in removed.iter().chain(&kept) {
        fs::write(folder.path().join(name), "x").unwrap();
    }
    let sub = folder.path().join("malware-20000102-000000000.twidx");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("malware-download-1-1.tmp"), "x").unwrap();

    assert_eq!(remove_old(folder.path(), &keep).unwrap(), removed.len());
    let files = folder.files();
    for name in removed {
        assert!(!files.contains(&name.to_string()), "{name}");
    }
    for name in kept {
        assert!(files.contains(&name.to_string()), "{name}");
    }
    assert!(keep.path().exists());
    assert!(sub.join("malware-download-1-1.tmp").exists());
    assert_eq!(
        remove_old(&folder.path().join("missing"), &keep).unwrap(),
        0
    );
}

#[test]
fn the_key_is_never_shown_or_stored() {
    let folder = Folder::new();
    let mut updater = Updater::new(folder.path().into());
    let mut shown = format!("{:?}", key());

    struct Spy(String);
    impl Download for Spy {
        fn download(&mut self, url: &ListUrl, _: &mut dyn Write) -> Result<(), DownloadError> {
            assert!(url.expose().contains(SECRET));
            self.0 = format!("{url:?}");
            Err(DownloadError::Status(500))
        }
    }
    let mut spy = Spy(String::new());
    let result = updater.update(Timestamp(START), Some(&key()), None, &mut spy);
    shown += &spy.0;
    shown += &format!("{result:?} {}", result.as_ref().unwrap_err());

    let mut site = site([
        list(10),
        list(1),
        fails(DownloadError::RateLimited {
            retry_after_seconds: None,
        }),
        offline(),
        fails(DownloadError::Rejected),
    ]);
    let old = installed(run(&mut updater, START + DAY, None, &mut site));
    for day in 2..6 {
        let result = run(&mut updater, START + day * DAY, Some(&old), &mut site);
        shown += &format!("{result:?} {}", result.as_ref().unwrap_err());
    }
    let result = updater.update(Timestamp(START), None, None, &mut site);
    shown += &format!("{result:?} {}", result.as_ref().unwrap_err());
    shown += &format!("{updater:?} {:?}", ApiKey::new("bad key!"));
    assert!(!shown.contains(SECRET), "{shown}");

    for name in folder.files() {
        let bytes = fs::read(folder.path().join(&name)).unwrap();
        assert!(!name.contains(SECRET));
        assert!(!bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));
    }
}
