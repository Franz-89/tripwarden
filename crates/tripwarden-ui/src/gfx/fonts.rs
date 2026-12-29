//! Which fonts the text is drawn with. Everybody can install a font for themselves without being
//! an administrator, under any name: whoever chooses the glyphs chooses what a question says.
use std::{
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    sync::OnceLock,
};
use tripwarden_win::access;
use windows::{
    Win32::{Foundation::E_FAIL, Graphics::DirectWrite::*},
    core::{Interface, PCWSTR, Result, w},
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

/// A family of Windows and the files that it is in.
struct Family {
    name: PCWSTR,
    files: &'static [&'static str],
}

const fn family(name: PCWSTR, files: &'static [&'static str]) -> Family {
    Family { name, files }
}

/// Newest first: Windows 11 has the first of each, Windows 10 only the second.
const TEXT: [Family; 2] = [
    family(w!("Segoe UI Variable Text"), &["SegUIVar.ttf"]),
    family(w!("Segoe UI"), &["segoeui.ttf", "seguisb.ttf"]),
];
const ICONS: [Family; 2] = [
    family(w!("Segoe Fluent Icons"), &["SegoeIcons.ttf"]),
    family(w!("Segoe MDL2 Assets"), &["segmdl2.ttf"]),
];
/// For the characters that the text font lacks, in this order. An edition of Windows may lack
/// some of them.
const OTHERS: [Family; 25] = [
    family(w!("Segoe UI"), &["segoeui.ttf", "seguisb.ttf"]),
    family(w!("Segoe UI Emoji"), &["seguiemj.ttf"]),
    family(w!("Segoe UI Symbol"), &["seguisym.ttf"]),
    family(w!("Microsoft YaHei UI"), &["msyh.ttc"]),
    family(w!("Yu Gothic UI"), &["YuGothM.ttc"]),
    family(w!("Malgun Gothic"), &["malgun.ttf"]),
    family(w!("Microsoft JhengHei UI"), &["msjh.ttc"]),
    family(w!("Nirmala UI"), &["Nirmala.ttc"]),
    family(w!("Nirmala UI"), &["Nirmala.ttf"]),
    family(w!("Leelawadee UI"), &["LeelawUI.ttf"]),
    family(w!("Ebrima"), &["ebrima.ttf"]),
    family(w!("Gadugi"), &["gadugi.ttf"]),
    family(w!("Myanmar Text"), &["mmrtext.ttf"]),
    family(w!("Microsoft Himalaya"), &["himalaya.ttf"]),
    family(w!("Mongolian Baiti"), &["monbaiti.ttf"]),
    family(w!("Microsoft Yi Baiti"), &["msyi.ttf"]),
    family(w!("Microsoft Tai Le"), &["taile.ttf"]),
    family(w!("Microsoft New Tai Lue"), &["ntailu.ttf"]),
    family(w!("Microsoft PhagsPa"), &["phagspa.ttf"]),
    family(w!("Javanese Text"), &["javatext.ttf"]),
    family(w!("MV Boli"), &["mvboli.ttf"]),
    family(w!("Segoe UI Historic"), &["seguihis.ttf"]),
    family(w!("SimSun"), &["simsun.ttc"]),
    family(w!("SimSun-ExtB"), &["simsunb.ttf"]),
    family(w!("MingLiU-ExtB"), &["mingliub.ttc"]),
];
/// All but what is for private use: what a font has there says nothing.
const PUBLIC: [DWRITE_UNICODE_RANGE; 2] = [
    DWRITE_UNICODE_RANGE {
        first: 0,
        last: 0xdfff,
    },
    DWRITE_UNICODE_RANGE {
        first: 0xf900,
        last: 0xe_ffff,
    },
];

pub(super) struct Fonts {
    pub(super) factory: IDWriteFactory,
    /// `None` for all those that the user has.
    collection: Option<IDWriteFontCollection>,
    fallback: Option<IDWriteFontFallback>,
    pub(super) text: PCWSTR,
    pub(super) icons: Option<PCWSTR>,
}

impl Fonts {
    /// All those that the user has, wherever they come from.
    pub(super) fn of_user() -> Result<Self> {
        let mut fonts = None;
        // SAFETY: DirectWrite creates and owns its factory, and the output is writable.
        let factory = unsafe {
            let factory: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?;
            factory.GetSystemFontCollection(&mut fonts, false)?;
            factory
        };
        let fonts = fonts.ok_or(E_FAIL)?;
        Ok(Self {
            factory,
            text: first(&TEXT, &fonts)?.unwrap_or(TEXT[1].name),
            icons: first(&ICONS, &fonts)?,
            collection: None,
            fallback: None,
        })
    }

    /// Only those that came with Windows, from files that only administrators can change. What
    /// none of them has is drawn as a missing character. Neither the settings of the user nor
    /// the substitutes and links in the registry have a say.
    ///
    /// Every file is opened here: about 30 ms, and a second when Windows has just started.
    pub(super) fn of_windows() -> Result<Self> {
        Self::of_folder(&folder()?)
    }

    fn of_folder(folder: &Path) -> Result<Self> {
        let chosen = Chosen::among(|file| unchangeable(folder, file)).ok_or(E_FAIL)?;
        // SAFETY: DirectWrite creates and owns its objects and copies the names, which are NUL
        // terminated and live through the calls.
        unsafe {
            let factory = isolated()?;
            let builder = factory.CreateFontSetBuilder()?;
            for file in &chosen.files {
                let path = folder.join(file);
                let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
                let file = factory.CreateFontFileReference(PCWSTR(path.as_ptr()), None)?;
                builder.AddFontFile(&file)?;
            }
            let fonts = factory.CreateFontCollectionFromFontSet(&builder.CreateFontSet()?)?;
            let fonts: IDWriteFontCollection = fonts.cast()?;
            let builder = factory.CreateFontFallbackBuilder()?;
            let others: Vec<_> = chosen.others.iter().map(|name| name.0).collect();
            builder.AddMapping(
                &PUBLIC,
                &others,
                &fonts,
                PCWSTR::null(),
                PCWSTR::null(),
                1.0,
            )?;
            Ok(Self {
                text: first(&TEXT, &fonts)?.ok_or(E_FAIL)?,
                icons: Some(first(&ICONS, &fonts)?.ok_or(E_FAIL)?),
                fallback: Some(builder.CreateFontFallback()?),
                collection: Some(fonts),
                factory: factory.cast()?,
            })
        }
    }

    pub(super) fn format(
        &self,
        family: PCWSTR,
        weight: DWRITE_FONT_WEIGHT,
        size: f32,
    ) -> Result<IDWriteTextFormat> {
        // SAFETY: The names are static and NUL terminated, and every object is live.
        unsafe {
            let format = self.factory.CreateTextFormat(
                family,
                self.collection.as_ref(),
                weight,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                size,
                w!(""),
            )?;
            if let Some(fallback) = &self.fallback {
                format
                    .cast::<IDWriteTextFormat1>()?
                    .SetFontFallback(fallback)?;
            }
            Ok(format)
        }
    }
}

/// A factory that uses nothing that other programs have a part in.
fn isolated() -> Result<IDWriteFactory5> {
    /// Never released: the fonts of an isolated factory do not keep it, and end with it.
    static FACTORY: OnceLock<IDWriteFactory5> = OnceLock::new();
    if let Some(factory) = FACTORY.get() {
        return Ok(factory.clone());
    }
    // SAFETY: DirectWrite creates and owns its factory.
    let factory = unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED)? };
    Ok(FACTORY.get_or_init(|| factory).clone())
}

/// The first family that is among `fonts`.
fn first(families: &[Family], fonts: &IDWriteFontCollection) -> Result<Option<PCWSTR>> {
    for family in families {
        let mut found = Default::default();
        // SAFETY: The name is static and NUL terminated, and the outputs are writable.
        unsafe { fonts.FindFamilyName(family.name, &mut 0, &mut found)? };
        if found.as_bool() {
            return Ok(Some(family.name));
        }
    }
    Ok(None)
}

/// What there is to draw with.
#[derive(Debug, PartialEq)]
struct Chosen {
    files: Vec<&'static str>,
    others: Vec<PCWSTR>,
}

impl Chosen {
    /// `None` without a font for the text or one for the icons.
    fn among(usable: impl Fn(&str) -> bool) -> Option<Self> {
        let whole = |family: &&Family| family.files.iter().all(|file| usable(file));
        let text = TEXT.iter().find(whole)?;
        let icons = ICONS.iter().find(whole)?;
        let others: Vec<_> = OTHERS.iter().filter(whole).collect();
        let mut files = Vec::new();
        for file in [text, icons].into_iter().chain(others.iter().copied()) {
            for file in file.files {
                if !files.contains(file) {
                    files.push(*file);
                }
            }
        }
        Some(Self {
            files,
            others: others.iter().map(|family| family.name).collect(),
        })
    }
}

/// Not from the environment, which the user can change.
fn folder() -> Result<PathBuf> {
    let mut buffer = [0u16; 260];
    // SAFETY: The buffer is as long as stated.
    let length =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    match buffer.get(..length) {
        Some(path) if length > 0 => {
            Ok(PathBuf::from(std::ffi::OsString::from_wide(path)).join("Fonts"))
        }
        _ => Err(E_FAIL.into()),
    }
}

/// Whether the file is there, is no link to elsewhere, and can be changed only by administrators,
/// like what it is in.
fn unchangeable(folder: &Path, file: &str) -> bool {
    let path = access::unchangeable(&folder.join(file)).ok();
    let parent = path.as_deref().and_then(Path::parent);
    parent.is_some_and(|parent| parent.as_os_str().eq_ignore_ascii_case(folder))
}

#[cfg(test)]
mod tests;
