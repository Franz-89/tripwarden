//! In a folder of their own below the temporary one, never in the Start menu.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::*;
use crate::autostart::com::create_shortcut;
use crate::winpath::oplock::{Oplock, held};

const WINDOW: &str = r"C:\Program Files\Tripwarden\tripwarden-ui.exe";

/// Stands for the Start menu, removed on drop.
struct Menu(PathBuf);

impl Menu {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("tripwarden-menu-{}-{count}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn shortcut(&self) -> PathBuf {
        self.0.join(NAME)
    }

    fn add(&self) -> Outcome {
        add(&self.shortcut(), Path::new(WINDOW)).unwrap()
    }

    fn remove(&self) -> Outcome {
        remove(&self.shortcut(), Path::new(WINDOW)).unwrap()
    }

    /// Neither written over nor removed.
    fn assert_left(&self, context: &str) {
        for outcome in [self.add(), self.remove()] {
            assert!(matches!(outcome, Outcome::NotOurs(_)), "{context}");
        }
    }
}

impl Drop for Menu {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Puts a file there that only an administrator may change.
fn put(path: &Path, bytes: &[u8]) {
    let mut file = secret_key::create(path, PROGRAM_FILE_SDDL).unwrap();
    file.write_all(bytes).unwrap();
}

#[test]
fn the_shortcut_opens_the_window_and_nothing_else() {
    let menu = Menu::new();
    assert_eq!(menu.add(), Outcome::Changed);
    let bytes = fs::read(menu.shortcut()).unwrap();
    let link = lnk::parse(&mut Cursor::new(&bytes)).unwrap().unwrap();
    assert!(!link.targets.is_empty());
    assert!(
        link.targets.iter().all(|target| target == WINDOW),
        "{link:?}"
    );
    assert_eq!(link.arguments, "");
    // Ordinary users cannot change where it leads.
    let file = fs::File::open(menu.shortcut()).unwrap();
    assert!(access::trusted(&file, CHANGES).unwrap());
    drop(file);

    assert_eq!(menu.add(), Outcome::Unchanged);
    assert_eq!(menu.remove(), Outcome::Changed);
    assert!(!menu.shortcut().exists());
    assert_eq!(menu.remove(), Outcome::Unchanged);
}

#[test]
fn a_shortcut_of_another_is_left() {
    let elsewhere = r"C:\Users\user\Downloads\tripwarden-ui.exe";
    let other = bytes(Path::new(elsewhere)).unwrap();
    let ours = bytes(Path::new(WINDOW)).unwrap();
    for (bytes, context) in [
        (&other[..], "another program"),
        (b"not a shortcut", "no shortcut"),
        (b"", "empty"),
        (&ours[..60], "cut short"),
    ] {
        let menu = Menu::new();
        put(&menu.shortcut(), bytes);
        menu.assert_left(context);
        assert_eq!(fs::read(menu.shortcut()).unwrap(), bytes, "{context}");
    }
}

#[test]
fn ours_with_arguments_or_open_to_others_is_left() {
    let menu = Menu::new();
    let made = menu.0.join("made.lnk");
    {
        let _com = Com::start();
        create_shortcut(&made, Path::new(WINDOW), "--finding 1").unwrap();
    }
    put(&menu.shortcut(), &fs::read(&made).unwrap());
    menu.assert_left("arguments");

    // With the permissions of the temporary folder, where the user may write.
    let menu = Menu::new();
    fs::write(menu.shortcut(), bytes(Path::new(WINDOW)).unwrap()).unwrap();
    menu.assert_left("open to others");
}

#[test]
fn a_link_or_a_folder_in_its_place_is_left_and_not_followed() {
    let menu = Menu::new();
    let precious = menu.0.join("precious");
    fs::write(&precious, "precious").unwrap();
    std::os::windows::fs::symlink_file(&precious, menu.shortcut()).unwrap();
    menu.assert_left("link");
    assert_eq!(fs::read_to_string(&precious).unwrap(), "precious");

    // A link to nothing: writing through it would make the file.
    let menu = Menu::new();
    let nothing = menu.0.join("nothing");
    std::os::windows::fs::symlink_file(&nothing, menu.shortcut()).unwrap();
    menu.assert_left("link to nothing");
    assert!(!nothing.exists());

    let menu = Menu::new();
    fs::create_dir(menu.shortcut()).unwrap();
    menu.assert_left("folder");
    assert!(menu.shortcut().is_dir());
}

/// Far longer than one request may wait, far shorter than for ever.
const LIMIT: Duration = Duration::from_secs(12);

#[test]
fn a_shortcut_that_another_holds_is_given_up_and_not_waited_for() {
    let menu = Menu::new();
    assert_eq!(menu.add(), Outcome::Changed);
    let path = menu.shortcut();
    let window = Path::new(WINDOW);
    // Held against a look at it, and only against its removal.
    let error = held(Oplock::file(&path), LIMIT, || add(&path, window)).unwrap_err();
    assert!(error.to_string().contains("holding"), "{error}");
    held(Oplock::file(&path), LIMIT, || remove(&path, window)).unwrap_err();
    for lock in [Oplock::shared_file, Oplock::attributes_only] {
        held(lock(&path), LIMIT, || remove(&path, window)).unwrap_err();
    }
    assert_eq!(menu.remove(), Outcome::Changed);
}

#[test]
fn what_a_power_cut_left_is_removed_and_the_shortcut_made() {
    let whole = bytes(Path::new(WINDOW)).unwrap();
    let mut half = whole.clone();
    half[60..].fill(0);
    for left in [&whole[..], &whole[..60], &half, &[], &[0; 900]] {
        for again in [true, false] {
            let menu = Menu::new();
            let new = menu.0.join(NEW);
            put(&new, left);
            let (outcome, expected) = if again {
                (menu.add(), Outcome::Changed)
            } else {
                (menu.remove(), Outcome::Unchanged)
            };
            assert_eq!(outcome, expected, "{} bytes", left.len());
            assert!(!new.exists(), "{} bytes", left.len());
            assert_eq!(menu.shortcut().exists(), again);
        }
    }
}

#[test]
fn what_another_has_put_under_the_name_we_write_to_is_left() {
    let other = bytes(Path::new(r"C:\Program Files\Other\other.exe")).unwrap();
    for made_by_an_administrator in [true, false] {
        let menu = Menu::new();
        let new = menu.0.join(NEW);
        if made_by_an_administrator {
            put(&new, &other);
        } else {
            fs::write(&new, "").unwrap();
        }
        assert_eq!(menu.add(), Outcome::NotOurs(new.display().to_string()));
        assert_eq!(menu.remove(), Outcome::Unchanged);
        assert!(new.exists() && !menu.shortcut().exists());
    }
}
