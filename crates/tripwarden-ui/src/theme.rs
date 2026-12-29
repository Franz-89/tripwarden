// From RustTaskManager, by the same author and under the same licence.
//! Colours: the design's own, or the ones of Windows in high contrast.
use std::{mem::size_of, ptr::null_mut, sync::OnceLock};
use tripwarden_view::Theme as ThemePreference;
use windows_sys::{
    Win32::{
        Foundation::{ERROR_SUCCESS, HWND},
        Graphics::{
            Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute},
            Gdi::{
                COLOR_BTNFACE, COLOR_BTNTEXT, COLOR_GRAYTEXT, COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT,
                COLOR_WINDOW, COLOR_WINDOWTEXT, GetSysColor,
            },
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

/// The colours of Windows in high contrast. Only these pairs are sure to be readable: `text` on
/// `window`, `button_text` on `button`, `highlight_text` on `highlight`, and `grey` on the first
/// two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contrast {
    pub window: Color,
    pub text: Color,
    pub button: Color,
    pub button_text: Color,
    pub highlight: Color,
    pub highlight_text: Color,
    /// What cannot be used.
    pub grey: Color,
}

impl Contrast {
    /// Black and white, for what must be readable whatever the colours of Windows are.
    const FIXED: Self = Self {
        window: Color::rgb(0x000000),
        text: Color::rgb(0xffffff),
        button: Color::rgb(0x000000),
        button_text: Color::rgb(0xffffff),
        highlight: Color::rgb(0xffffff),
        highlight_text: Color::rgb(0x000000),
        grey: Color::rgb(0xa6a6a6),
    };

    /// These, or the fixed ones if something could not be read, or the ring around what has the
    /// keyboard not be seen.
    fn or_readable(self) -> Self {
        let readable = [
            (self.text, self.window),
            (self.button_text, self.button),
            (self.grey, self.button),
            (self.highlight_text, self.highlight),
            (self.highlight, self.window),
        ]
        .into_iter()
        .all(|(one, other)| one.contrast(other) >= 3.0);
        if readable { self } else { Self::FIXED }
    }

    /// `None` when high contrast is off.
    fn now() -> Option<Self> {
        if let Some(pretended) = crate::pretend::contrast_now() {
            return Some(pretended);
        }
        let mut state = HIGHCONTRASTW {
            cbSize: size_of::<HIGHCONTRASTW>() as u32,
            ..Default::default()
        };
        // SAFETY: SPI writes the documented HIGHCONTRASTW, whose size it is given.
        unsafe {
            SystemParametersInfoW(
                SPI_GETHIGHCONTRAST,
                state.cbSize,
                (&raw mut state).cast(),
                0,
            )
        };
        if state.dwFlags & HCF_HIGHCONTRASTON == 0 {
            return None;
        }
        // SAFETY: GetSysColor takes a system color index and returns a COLORREF.
        let color = |index| opaque_color(unsafe { GetSysColor(index) });
        Some(Self {
            window: color(COLOR_WINDOW),
            text: color(COLOR_WINDOWTEXT),
            button: color(COLOR_BTNFACE),
            button_text: color(COLOR_BTNTEXT),
            highlight: color(COLOR_HIGHLIGHT),
            highlight_text: color(COLOR_HIGHLIGHTTEXT),
            grey: color(COLOR_GRAYTEXT),
        })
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
    /// Behind the label of a button, and the label.
    pub button: Color,
    pub button_text: Color,
    pub hover: Color,
    pub accent: Color,
    /// What is drawn on `accent`.
    pub on_accent: Color,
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
        Self::with(preference, forced, opaque, Contrast::now())
    }

    /// Like [`Theme::current`], without looking at the environment, and never with colours that
    /// hide the words: any program of the user can change those of Windows.
    pub(crate) fn plain(preference: ThemePreference) -> Self {
        let contrast = Contrast::now().map(Contrast::or_readable);
        Self::with(preference, None, false, contrast)
    }

    fn with(
        preference: ThemePreference,
        forced: Option<bool>,
        opaque: bool,
        contrast: Option<Contrast>,
    ) -> Self {
        let system_dark = registry_dword(PERSONALIZE, w!("AppsUseLightTheme")) == Some(0);
        let dark = resolve_dark(forced, preference, system_dark);
        let accent = registry_dword(w!("Software\\Microsoft\\Windows\\DWM"), w!("AccentColor"))
            .map_or(Color::rgb(0x0067c0), opaque_color);
        let transparent =
            !opaque && registry_dword(PERSONALIZE, w!("EnableTransparency")) != Some(0);
        let mut motion = 1_i32;
        // SAFETY: SPI writes the documented BOOL output synchronously.
        unsafe {
            SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut motion).cast(), 0)
        };
        Self::build(dark, accent, transparent, motion != 0, contrast)
    }

    /// Pure theme construction; `high_contrast` is there when it is on in Windows, and then
    /// wins over the chosen light or dark theme.
    fn build(
        dark: bool,
        accent: Color,
        transparent: bool,
        motion: bool,
        high_contrast: Option<Contrast>,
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

    /// Only the colours of Windows.
    pub fn with_high_contrast(colors: Contrast) -> Self {
        let (bg, fg) = (colors.window, colors.text);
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
            disabled: colors.grey,
            button: colors.button,
            button_text: colors.button_text,
            hover: colors.highlight,
            accent: colors.highlight,
            on_accent: colors.highlight_text,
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
            button: if dark {
                surface.mix(text, 0.06)
            } else {
                surface
            },
            button_text: text,
            hover,
            accent,
            on_accent: Color::rgb(0xffffff),
            warning,
            review,
            good,
        }
    }
}

impl Theme {
    /// What is drawn on the pill of what is selected.
    pub(crate) fn on_lens(&self) -> Color {
        if self.high_contrast {
            self.on_accent
        } else {
            self.text
        }
    }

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
pub(crate) mod tests {
    use super::*;
    use ThemePreference::{Dark, Light, System};

    /// "High contrast black", as Windows 10 has it.
    pub(crate) const BLACK: Contrast = Contrast {
        window: Color::rgb(0x000000),
        text: Color::rgb(0xffffff),
        button: Color::rgb(0x000000),
        button_text: Color::rgb(0xffffff),
        highlight: Color::rgb(0x1aebff),
        highlight_text: Color::rgb(0x000000),
        grey: Color::rgb(0x3ff23f),
    };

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
        let colors = BLACK;
        for preference in [System, Light, Dark] {
            let dark = resolve_dark(None, preference, false);
            let theme = Theme::build(dark, Color::rgb(0x0067c0), true, true, Some(colors));
            assert!(theme.high_contrast && theme.dark && !theme.transparent && !theme.motion);
            assert_eq!(theme.background, colors.window);
            assert_eq!(theme.text, colors.text);
        }
    }

    #[test]
    fn both_windows_take_the_contrast_of_windows() {
        std::thread::spawn(|| {
            crate::pretend::contrast(BLACK);
            for theme in [Theme::current(Light), Theme::plain(Light)] {
                assert_eq!(theme, Theme::with_high_contrast(BLACK));
            }
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_decision_is_not_asked_in_colours_that_hide_it() {
        std::thread::spawn(|| {
            let near = |color: Color| color.mix(Color::rgb(0x808080), 0.3);
            for hidden in [
                Contrast {
                    text: near(BLACK.window),
                    ..BLACK
                },
                Contrast {
                    window: BLACK.text,
                    ..BLACK
                },
                Contrast {
                    button_text: BLACK.button,
                    ..BLACK
                },
                Contrast {
                    button: near(BLACK.button_text),
                    ..BLACK
                },
                Contrast {
                    grey: near(BLACK.button),
                    ..BLACK
                },
                Contrast {
                    highlight_text: near(BLACK.highlight),
                    ..BLACK
                },
                Contrast {
                    highlight: near(BLACK.window),
                    highlight_text: Color::rgb(0xffffff),
                    ..BLACK
                },
            ] {
                crate::pretend::contrast(hidden);
                assert_eq!(Theme::current(Light), Theme::with_high_contrast(hidden));
                let theme = Theme::plain(Light);
                assert!(theme.high_contrast);
                for (one, other) in [
                    (theme.text, theme.background),
                    (theme.button_text, theme.button),
                    (theme.disabled, theme.button),
                    (theme.on_accent, theme.accent),
                    (theme.accent, theme.background),
                ] {
                    assert!(one.contrast(other) >= 4.5, "{hidden:?}");
                }
            }
        })
        .join()
        .unwrap();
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
