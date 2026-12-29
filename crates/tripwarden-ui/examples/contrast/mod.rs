//! The high contrast themes that Windows brings, by name, to be pretended: nothing is changed in
//! Windows.
use tripwarden_ui::theme::{Color, Contrast};

/// Window, text, button, its text, highlight, its text, grey.
const THEMES: [(&str, [u32; 7]); 7] = [
    // Windows 10.
    (
        "black",
        [
            0x000000, 0xffffff, 0x000000, 0xffffff, 0x1aebff, 0x000000, 0x3ff23f,
        ],
    ),
    (
        "white",
        [
            0xffffff, 0x000000, 0xffffff, 0x000000, 0x37006e, 0xffffff, 0x600000,
        ],
    ),
    (
        "one",
        [
            0x000000, 0xffff00, 0x000000, 0xffff00, 0x008000, 0xffffff, 0x00ff00,
        ],
    ),
    // Windows 11.
    (
        "aquatic",
        [
            0x202020, 0xffffff, 0x202020, 0xffffff, 0x8ee3f0, 0x263b50, 0xa6a6a6,
        ],
    ),
    (
        "desert",
        [
            0xfffaef, 0x3d3d3d, 0xfffaef, 0x202020, 0x903909, 0xfff5e3, 0x676767,
        ],
    ),
    (
        "dusk",
        [
            0x2d3236, 0xffffff, 0x2d3236, 0xb6f6f0, 0xa1bfde, 0x212d3b, 0xa6a6a6,
        ],
    ),
    (
        "night",
        [
            0x000000, 0xffffff, 0x000000, 0xffee32, 0xd6b4fd, 0x2b2b2b, 0xa6a6a6,
        ],
    ),
];

pub fn names() -> impl Iterator<Item = &'static str> {
    THEMES.iter().map(|(name, _)| *name)
}

pub fn named(name: &str) -> Option<Contrast> {
    let (_, colors) = THEMES.iter().find(|(other, _)| *other == name)?;
    let [
        window,
        text,
        button,
        button_text,
        highlight,
        highlight_text,
        grey,
    ] = colors.map(Color::rgb);
    Some(Contrast {
        window,
        text,
        button,
        button_text,
        highlight,
        highlight_text,
        grey,
    })
}
