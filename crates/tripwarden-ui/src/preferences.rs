//! What the window remembers, in `ui.ini`. The file belongs to the user and anything may be in
//! it: what makes no sense is as if it were not there.
use crate::app::Placement;
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    ptr::null_mut,
};
use tripwarden_view::{Language, Theme};
use windows_sys::Win32::{
    Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, SECURITY_IDENTIFICATION},
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Preferences {
    pub theme: Theme,
    /// `None` until the user chooses one.
    pub language: Option<Language>,
    pub placement: Option<Placement>,
}

const FILE: &str = "ui.ini";
/// A file of ours has about 100 bytes.
const MOST: u64 = 4096;
/// Beyond this no desktop goes.
const FAR: i32 = 65_536;

const THEMES: [(&str, Theme); 3] = [
    ("system", Theme::System),
    ("light", Theme::Light),
    ("dark", Theme::Dark),
];
const LANGUAGES: [(&str, Language); 2] = [("it", Language::Italian), ("en", Language::English)];

/// Where the file of this user is.
pub fn folder() -> Option<PathBuf> {
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    local.is_absolute().then(|| local.join("Tripwarden"))
}

/// The same without looking at the environment, which anything that the user runs can change.
pub(crate) fn known_folder() -> Option<PathBuf> {
    let mut path = null_mut();
    // SAFETY: the identifier is static and `path` receives a string freed below, which may be
    // null after a failure.
    let local = unsafe {
        let known = SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, null_mut(), &mut path);
        let local = (known >= 0 && !path.is_null()).then(|| {
            let length = (0..).take_while(|&at| *path.add(at) != 0).count();
            PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(
                path, length,
            )))
        });
        CoTaskMemFree(path.cast());
        local
    };
    local.map(|local| local.join("Tripwarden"))
}

impl Preferences {
    pub fn read(folder: &Path) -> Self {
        let mut text = String::new();
        // The process of a decision reads it too. A link could lead it to a pipe, whose owner
        // must not get to act with its rights.
        let read = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(folder.join(FILE))
            .and_then(|file| {
                if !file.metadata()?.is_file() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                file.take(MOST + 1).read_to_string(&mut text)
            });
        match read {
            Ok(length) if length as u64 <= MOST => Self::from_text(&text),
            _ => Self::default(),
        }
    }

    /// Changes some of what the file says and keeps the rest.
    pub fn change(folder: &Path, change: impl FnOnce(&mut Self)) -> io::Result<()> {
        let before = Self::read(folder);
        let mut after = before;
        change(&mut after);
        if after == before {
            return Ok(());
        }
        fs::create_dir_all(folder)?;
        // Written aside and then renamed: whoever reads finds the old file or the new one.
        let aside = folder.join(format!("{FILE}.{}.tmp", std::process::id()));
        let written = File::create(&aside)
            .and_then(|mut file| {
                file.write_all(after.to_text().as_bytes())?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&aside, folder.join(FILE)));
        if written.is_err() {
            let _ = fs::remove_file(&aside);
        }
        written
    }

    fn from_text(text: &str) -> Self {
        let mut found = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "theme" => found.theme = named(&THEMES, value).unwrap_or_default(),
                "language" => found.language = named(&LANGUAGES, value),
                "window" => found.placement = placement(value),
                _ => {}
            }
        }
        found
    }

    fn to_text(self) -> String {
        let mut text = String::from("[ui]\n");
        for (name, theme) in THEMES {
            if theme == self.theme {
                text += &format!("theme={name}\n");
            }
        }
        for (name, language) in LANGUAGES {
            if Some(language) == self.language {
                text += &format!("language={name}\n");
            }
        }
        if let Some(place) = self.placement {
            let Placement {
                x,
                y,
                width,
                height,
                maximized,
            } = place;
            let end = if maximized { " maximized" } else { "" };
            text += &format!("window={x} {y} {width} {height}{end}\n");
        }
        text
    }
}

fn named<T: Copy>(names: &[(&str, T)], name: &str) -> Option<T> {
    let mut names = names.iter();
    names
        .find(|(known, _)| *known == name)
        .map(|(_, value)| *value)
}

fn placement(text: &str) -> Option<Placement> {
    let mut words = text.split_ascii_whitespace();
    let mut number = |least: i32| {
        let number: i32 = words.next()?.parse().ok()?;
        (least..=FAR).contains(&number).then_some(number)
    };
    let (x, y, width, height) = (number(-FAR)?, number(-FAR)?, number(1)?, number(1)?);
    let maximized = match (words.next(), words.next()) {
        (None, _) => false,
        (Some("maximized"), None) => true,
        _ => return None,
    };
    Some(Placement {
        x,
        y,
        width,
        height,
        maximized,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of this test only, removed at the end.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let name = format!("tripwarden-ui-{}-{name}", std::process::id());
            Self(std::env::temp_dir().join(name))
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const PLACE: Placement = Placement {
        x: -1200,
        y: 30,
        width: 1100,
        height: 720,
        maximized: true,
    };

    #[test]
    fn what_is_written_is_read_again() {
        let folder = Folder::new("again");
        assert_eq!(Preferences::read(&folder.0), Preferences::default());
        let mut expected = Preferences::default();
        for (_, theme) in THEMES {
            for (_, language) in LANGUAGES {
                expected.theme = theme;
                expected.language = Some(language);
                let set = |now: &mut Preferences| {
                    now.theme = theme;
                    now.language = Some(language);
                };
                Preferences::change(&folder.0, set).unwrap();
                assert_eq!(Preferences::read(&folder.0), expected);
            }
        }
        // The rest stays.
        for maximized in [true, false] {
            let place = Placement { maximized, ..PLACE };
            expected.placement = Some(place);
            Preferences::change(&folder.0, |now| now.placement = Some(place)).unwrap();
            assert_eq!(Preferences::read(&folder.0), expected);
        }
        let files: Vec<_> = fs::read_dir(&folder.0).unwrap().collect();
        assert_eq!(files.len(), 1, "nothing is left aside");
    }

    #[test]
    fn a_change_that_cannot_be_written_leaves_nothing_behind() {
        let folder = Folder::new("refused");
        // A folder where the file should be.
        fs::create_dir_all(folder.0.join(FILE)).unwrap();
        assert!(Preferences::change(&folder.0, |now| now.placement = Some(PLACE)).is_err());
        assert_eq!(fs::read_dir(&folder.0).unwrap().count(), 1);
    }

    #[test]
    fn a_bad_file_means_the_defaults() {
        let folder = Folder::new("bad");
        fs::create_dir_all(&folder.0).unwrap();
        let huge = format!("theme=dark\n{}", " ".repeat(MOST as usize));
        for bytes in [
            &b""[..],
            b"\0\0\0\0",
            b"\xff\xfe=\xff",
            b"theme",
            b"theme=\nlanguage=xx\nwindow=",
            b"THEME=dark",
            huge.as_bytes(),
        ] {
            fs::write(folder.0.join(FILE), bytes).unwrap();
            assert_eq!(Preferences::read(&folder.0), Preferences::default());
        }
    }

    #[test]
    fn the_folder_is_known_without_the_environment() {
        let known = known_folder().unwrap();
        assert!(known.is_absolute() && known.ends_with("Tripwarden"));
    }

    #[test]
    fn a_wrong_line_does_not_spoil_the_others() {
        let text = "; note\r\n[ui]\r\n theme = dark \r\nwindow=1 2 3\r\nnew=7\r\nlanguage=en\r\n";
        let read = Preferences::from_text(text);
        assert_eq!(read.theme, Theme::Dark);
        assert_eq!(read.language, Some(Language::English));
        assert_eq!(read.placement, None);
    }

    #[test]
    fn a_place_is_four_sensible_numbers() {
        assert_eq!(placement("-1200 30 1100 720 maximized"), Some(PLACE));
        for bad in [
            "",
            "1 2 3",
            "1 2 0 4",
            "1 2 3 -4",
            "1 2 3 4 5",
            "1 2 3 4 maximized 5",
            "1 2 3 65537",
            "-2147483648 0 2147483647 2147483647",
            "99999999999 0 100 100",
            "NaN 0 1 1",
        ] {
            assert_eq!(placement(bad), None, "{bad}");
        }
    }
}
