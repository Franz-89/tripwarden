// From RustTaskManager, by the same author and under the same licence.
//! Colours: the design's own, or the ones of Windows in high contrast.
use std::{mem::size_of, ptr::null_mut, sync::OnceLock};
use tripwarden_view::Theme as ThemePreference;
use windows_sys::{
    Win32::{
        Foundation::{ERROR_SUCCESS, HWND},
        Graphics::{
            Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute},
            Gdi::{COLOR_GRAYTEXT, COLOR_HIGHLIGHT, COLOR_WINDOW, COLOR_WINDOWTEXT, GetSysColor},
        },
        System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW},
        UI::{
            Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW},
            WindowsAndMessaging::{
                SPI_GETCLIENTAREAANIMATION, SPI_GETHIGHCONTRAST, SystemParametersInfoW,
            },
        },
    },
    core::PCWSTR,
    w,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Color(pub u32);

impl Color {
    pub const fn rgb(rgb: u32) -> Self {
        Self((rgb << 8) | 0xff)
    }

    pub fn channels(self) -> [f32; 4] {
        self.0.to_be_bytes().map(|value| f32::from(value) / 255.0)
    }

    pub fn colorref(self) -> u32 {
        let [red, green, blue, _] = self.0.to_be_bytes();
        u32::from_le_bytes([red, green, blue, 0])
    }

    pub fn luminance(self) -> f32 {
        let [r, g, b, _] = self.channels().map(|c| {
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        });
        r * 0.2126 + g * 0.7152 + b * 0.0722
    }

    pub fn contrast(self, other: Self) -> f32 {
        let a = self.luminance() + 0.05;
        let b = other.luminance() + 0.05;
        a.max(b) / a.min(b)
    }

    pub fn mix(self, overlay: Self, fraction: f32) -> Self {
        let base = self.0.to_be_bytes();
        let overlay = overlay.0.to_be_bytes();
        Self(u32::from_be_bytes(std::array::from_fn(|i| {
            (f32::from(base[i]) + (f32::from(overlay[i]) - f32::from(base[i])) * fraction).round()
                as u8
        })))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Theme {
    pub dark: bool,
    pub transparent: bool,
    pub high_contrast: bool,
    /// Whether things may slide instead of jumping.
    pub motion: bool,
    pub background: Color,
    pub surface: Color,
    pub border: Color,
    pub text: Color,
    pub secondary: Color,
    /// The label of a button that is off; the reason is written beside it in `secondary`.
    pub disabled: Color,
    pub hover: Color,
    pub accent: Color,
    /// High risk.
    pub warning: Color,
    /// To review.
    pub review: Color,
    /// "Everything works": only the dot beside the words.
    pub good: Color,
}

const PERSONALIZE: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");

/// `TRIPWARDEN_UI_THEME` wins over the user's choice, which wins over the system setting.
fn resolve_dark(env: Option<bool>, preference: ThemePreference, system_dark: bool) -> bool {
    env.unwrap_or(match preference {
        ThemePreference::System => system_dark,
        ThemePreference::Light => false,
        ThemePreference::Dark => true,
    })
}

impl Theme {
    pub fn current(preference: ThemePreference) -> Self {
        static OVERRIDES: OnceLock<(Option<bool>, bool)> = OnceLock::new();
        let &(forced, opaque) = OVERRIDES.get_or_init(|| {
            (
                match std::env::var("TRIPWARDEN_UI_THEME").as_deref() {
                    Ok("light") => Some(false),
                    Ok("dark") => Some(true),
                    _ => None,
                },
                std::env::var("TRIPWARDEN_UI_TRANSPARENCY").as_deref() == Ok("0"),
            )
        });
        Self::with(preference, forced, opaque)
    }

    /// Like [`Theme::current`], without looking at the environment.
    pub(crate) fn plain(preference: ThemePreference) -> Self {
        Self::with(preference, None, false)
    }

    fn with(preference: ThemePreference, forced: Option<bool>, opaque: bool) -> Self {
        let system_dark = registry_dword(PERSONALIZE, w!("AppsUseLightTheme")) == Some(0);
        let dark = resolve_dark(forced, preference, system_dark);
        let accent = registry_dword(w!("Software\\Microsoft\\Windows\\DWM"), w!("AccentColor"))
            .map_or(Color::rgb(0x0067c0), opaque_color);
        let transparent =
            !opaque && registry_dword(PERSONALIZE, w!("EnableTransparency")) != Some(0);
        let mut hc = HIGHCONTRASTW {
            cbSize: size_of::<HIGHCONTRASTW>() as u32,
            ..Default::default()
        };
        let mut motion = 1_i32;
        // SAFETY: SPI writes the documented HIGHCONTRASTW and BOOL outputs synchronously.
        unsafe {
            SystemParametersInfoW(SPI_GETHIGHCONTRAST, hc.cbSize, (&raw mut hc).cast(), 0);
            SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut motion).cast(), 0);
        }
        let high_contrast = (hc.dwFlags & HCF_HIGHCONTRASTON != 0).then(|| {
            [
                COLOR_WINDOW,
                COLOR_WINDOWTEXT,
                COLOR_HIGHLIGHT,
                COLOR_GRAYTEXT,
            ]
            // SAFETY: GetSysColor takes a system color index and returns a COLORREF.
            .map(|index| opaque_color(unsafe { GetSysColor(index) }))
        });
        Self::build(dark, accent, transparent, motion != 0, high_contrast)
    }

    /// Pure theme construction; `high_contrast` is there when it is on in Windows, and then
    /// wins over the chosen light or dark theme.
    fn build(
        dark: bool,
        accent: Color,
        transparent: bool,
        motion: bool,
        high_contrast: Option<[Color; 4]>,
    ) -> Self {
        match high_contrast {
            Some(colors) => Self::with_high_contrast(colors),
            None => Self {
                transparent,
                motion,
                ..Self::new(dark, accent)
            },
        }
    }

    /// Only the colours of Windows: `[window, text, highlight, gray text]`.
    pub fn with_high_contrast([bg, fg, highlight, gray]: [Color; 4]) -> Self {
        Self {
            dark: bg.luminance() < fg.luminance(),
            high_contrast: true,
            transparent: false,
            motion: false,
            background: bg,
            surface: bg,
            border: fg,
            text: fg,
            secondary: fg,
            disabled: gray,
            hover: bg,
            accent: highlight,
            warning: fg,
            review: fg,
            good: fg,
        }
    }

    pub fn new(dark: bool, accent: Color) -> Self {
        let [
            background,
            surface,
            border,
            text,
            secondary,
            hover,
            warning,
            review,
            good,
        ] = if dark {
            [
                0x1b1c1f, 0x26282d, 0x3c3f46, 0xf3f4f6, 0xb9bec9, 0x34363b, 0xff99a4, 0xffc45c,
                0x4dad80,
            ]
        } else {
            [
                0xf4f6fa, 0xffffff, 0xdce1e9, 0x191c23, 0x4c5360, 0xe9ecf1, 0xc42b1c, 0x9d5d00,
                0x2e9e6a,
            ]
        }
        .map(Color::rgb);
        Self {
            dark,
            high_contrast: false,
            transparent: true,
            motion: true,
            background,
            surface,
            border,
            text,
            secondary,
            disabled: secondary.mix(surface, 0.4),
            hover,
            accent,
            warning,
            review,
            good,
        }
    }
}

impl Theme {
    pub(crate) fn apply_title_bar(&self, window: HWND) {
        let enabled = i32::from(self.dark);
        // Older builds of Windows 10 knew the same BOOL as attribute 19.
        for attribute in [DWMWA_USE_IMMERSIVE_DARK_MODE as u32, 19] {
            // SAFETY: The caller owns a live window, and the value is a BOOL of the given size.
            let status = unsafe {
                DwmSetWindowAttribute(
                    window,
                    attribute,
                    (&raw const enabled).cast(),
                    size_of::<i32>() as u32,
                )
            };
            if status >= 0 {
                break;
            }
        }
    }
}

/// A colour as Windows stores it, `0x??BBGGRR`.
fn opaque_color(abgr: u32) -> Color {
    let [r, g, b, _] = abgr.to_le_bytes();
    Color(u32::from_be_bytes([r, g, b, 255]))
}

fn registry_dword(path: PCWSTR, name: PCWSTR) -> Option<u32> {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: Both strings are static and NUL terminated, and the DWORD buffer is writable.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            path,
            name,
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    (status == ERROR_SUCCESS && size == size_of::<u32>() as u32).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ThemePreference::{Dark, Light, System};

    #[test]
    fn resolve_dark_follows_system_by_default() {
        assert!(resolve_dark(None, System, true));
        assert!(!resolve_dark(None, System, false));
    }

    #[test]
    fn explicit_preference_overrides_system() {
        assert!(resolve_dark(None, Dark, false));
        assert!(!resolve_dark(None, Light, true));
    }

    #[test]
    fn env_override_beats_preference() {
        assert!(!resolve_dark(Some(false), Dark, true));
        assert!(resolve_dark(Some(true), Light, false));
    }

    #[test]
    fn high_contrast_wins_over_preference() {
        let colors = [0x000000, 0xffffff, 0x1aebff, 0x3ff23f].map(Color::rgb);
        for preference in [System, Light, Dark] {
            let dark = resolve_dark(None, preference, false);
            let theme = Theme::build(dark, Color::rgb(0x0067c0), true, true, Some(colors));
            assert!(theme.high_contrast && theme.dark && !theme.transparent && !theme.motion);
            assert_eq!(theme.background, colors[0]);
            assert_eq!(theme.text, colors[1]);
        }
    }

    #[test]
    fn light_and_dark_text_meet_contrast() {
        for dark in [false, true] {
            let theme = Theme::new(dark, Color::rgb(0x0067c0));
            for (name, fg, bg, least) in [
                ("text/surface", theme.text, theme.surface, 4.5),
                ("text/background", theme.text, theme.background, 4.5),
                ("secondary/surface", theme.secondary, theme.surface, 4.5),
                ("high/surface", theme.warning, theme.surface, 4.5),
                ("review/surface", theme.review, theme.surface, 4.5),
                // The count inside the badge of a tab.
                ("background/high", theme.background, theme.warning, 4.5),
                ("background/review", theme.background, theme.review, 4.5),
                // A dot is a shape, not text.
                ("good/surface", theme.good, theme.surface, 3.0),
            ] {
                let ratio = fg.contrast(bg);
                assert!(ratio >= least, "dark={dark} {name}: {ratio}");
            }
        }
    }
}
