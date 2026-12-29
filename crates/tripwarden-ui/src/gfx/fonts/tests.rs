use super::*;
use crate::{
    TextStyle,
    gfx::Graphics,
    metrics::{Dpi, Rect},
    theme::{Color, Theme},
};
use std::{collections::BTreeSet, ffi::OsString};

fn files_of(face: &IDWriteFontFace) -> Vec<PathBuf> {
    // SAFETY: The outputs are as long as stated, and a key is valid as long as its file.
    unsafe {
        let mut count = 0;
        face.GetFiles(&mut count, None).unwrap();
        let mut files = vec![None; count as usize];
        face.GetFiles(&mut count, Some(files.as_mut_ptr())).unwrap();
        let path = |file: Option<IDWriteFontFile>| {
            let file = file.unwrap();
            let (mut key, mut length) = (std::ptr::null_mut(), 0);
            file.GetReferenceKey(&mut key, &mut length).unwrap();
            // Another loader would mean a font that is not a file of this PC.
            let loader: IDWriteLocalFontFileLoader = file.GetLoader().unwrap().cast().unwrap();
            let letters = loader.GetFilePathLengthFromKey(key, length).unwrap();
            let mut path = vec![0; letters as usize + 1];
            loader.GetFilePathFromKey(key, length, &mut path).unwrap();
            PathBuf::from(OsString::from_wide(&path[..letters as usize]))
        };
        files.into_iter().map(path).collect()
    }
}

impl Graphics {
    /// Of every font that something kept was drawn with.
    pub(crate) fn font_files(&self) -> BTreeSet<String> {
        names(self.text.faces().flat_map(files_of))
    }
}

/// The names of `files`, which must all be of Windows.
fn names(files: impl Iterator<Item = PathBuf>) -> BTreeSet<String> {
    let windows = folder().unwrap();
    let name = |file: PathBuf| {
        let parent = file.parent().unwrap().as_os_str();
        assert!(parent.eq_ignore_ascii_case(&windows), "{file:?}");
        file.file_name().unwrap().to_string_lossy().to_lowercase()
    };
    files.map(name).collect()
}

const STYLES: [TextStyle; 8] = [
    TextStyle::Body,
    TextStyle::Numeric,
    TextStyle::Header,
    TextStyle::TabularBody,
    TextStyle::Tab,
    TextStyle::Center,
    TextStyle::Section,
    TextStyle::Icon,
];

fn drawn(text: &str) -> BTreeSet<String> {
    let mut gfx = Graphics::with_fonts_of_windows((400, 100), Dpi::new(144)).unwrap();
    let theme = Theme::new(false, Color::rgb(0x0067c0));
    gfx.frame(&theme, |gfx| {
        for style in STYLES {
            // The narrow one is cut, with an ellipsis.
            for right in [260.0, 20.0] {
                let rect = Rect {
                    left: 0.0,
                    top: 0.0,
                    right,
                    bottom: 40.0,
                };
                gfx.text(text, rect, style, theme.text)?;
            }
        }
        Ok(())
    })
    .unwrap();
    gfx.font_files()
}

#[test]
fn every_glyph_comes_from_a_file_of_windows() {
    let windows = folder().unwrap();
    for (text, file) in [
        ("Latin è ß", None),
        ("Ελληνικά", None),
        ("Кириллица", None),
        ("文件夹 資料夾", Some("msyh.ttc")),
        ("ひらがな カタカナ", None),
        ("한국어", None),
        ("العربية עברית", None),
        ("हिन्दी தமிழ் ไทย አማርኛ", None),
        ("\u{1f600}\u{1f468}\u{200d}\u{1f469}", Some("seguiemj.ttf")),
        ("→ ☂ ✂ ⌘ \u{1d400}", Some("seguisym.ttf")),
        ("\u{e72e}\u{f8ff}\u{10_fffd}", None),
        ("\u{378}\u{5_0000}\u{ffff}\u{fdd0}", None),
        ("\u{202e}\u{0}\u{200b}\u{feff}\t\n", None),
        ("a\u{301}\u{302}\u{0489}", None),
        ("\u{2_0000}\u{3_0000}\u{1_3000}\u{1_2000}", None),
    ] {
        let files = drawn(text);
        assert!(
            file.is_none_or(|file| files.contains(file) || !windows.join(file).exists()),
            "{text}: {files:?}"
        );
    }
}

#[test]
fn no_other_font_can_be_found() {
    let fonts = Fonts::of_windows().unwrap().collection.unwrap();
    let mut files = Vec::new();
    // SAFETY: Every index is within its count.
    unsafe {
        for family in 0..fonts.GetFontFamilyCount() {
            let family = fonts.GetFontFamily(family).unwrap();
            for font in 0..family.GetFontCount() {
                let face = family.GetFont(font).unwrap().CreateFontFace().unwrap();
                files.extend(files_of(&face));
            }
        }
    }
    let known = |name: &str| {
        let families = TEXT.iter().chain(&ICONS).chain(&OTHERS);
        let mut files = families.flat_map(|family| family.files);
        files.any(|file| file.eq_ignore_ascii_case(name))
    };
    let names = names(files.into_iter());
    assert!(
        names.len() > 3 && names.iter().all(|name| known(name)),
        "{names:?}"
    );
}

#[test]
fn the_fonts_are_those_of_this_windows() {
    let ten = ["segoeui.ttf", "seguisb.ttf", "segmdl2.ttf"];
    let chosen = |there: &[&str]| Chosen::among(|file| there.contains(&file));
    let names = |chosen: &Chosen| -> Vec<String> {
        let names = chosen.others.iter();
        // SAFETY: The names are static and NUL terminated.
        names
            .map(|name| unsafe { name.to_string() }.unwrap())
            .collect()
    };

    let on_ten = chosen(&ten).unwrap();
    assert_eq!(on_ten.files, ten);
    assert_eq!(names(&on_ten), ["Segoe UI"]);
    let new = ["SegUIVar.ttf", "SegoeIcons.ttf", "msyh.ttc", "other.ttf"];
    let on_eleven = chosen(&[&new[..], &ten].concat()).unwrap();
    let files = [
        "SegUIVar.ttf",
        "SegoeIcons.ttf",
        "segoeui.ttf",
        "seguisb.ttf",
        "msyh.ttc",
    ];
    assert_eq!(on_eleven.files, files);
    assert_eq!(names(&on_eleven), ["Segoe UI", "Microsoft YaHei UI"]);

    // A family needs all its files, and there must be one for the text and one for the icons.
    for lacking in ten {
        let there: Vec<_> = ten.into_iter().filter(|file| *file != lacking).collect();
        assert_eq!(chosen(&there), None, "{lacking}");
    }
}

#[test]
fn files_that_the_user_can_change_are_not_used() {
    let windows = folder().unwrap();
    assert!(unchangeable(&windows, "segoeui.ttf"));
    assert!(!unchangeable(&windows, "not-there.ttf"));
    assert!(!unchangeable(&windows, r"..\System32\cmd.exe"));

    let mine = std::env::temp_dir().join(format!("tripwarden-fonts-{}", std::process::id()));
    std::fs::create_dir(&mine).unwrap();
    for file in ["segoeui.ttf", "seguisb.ttf", "segmdl2.ttf"] {
        std::fs::copy(windows.join(file), mine.join(file)).unwrap();
    }
    let used = Fonts::of_folder(&mine).is_ok();
    std::fs::remove_dir_all(&mine).unwrap();
    assert!(!used);
}
