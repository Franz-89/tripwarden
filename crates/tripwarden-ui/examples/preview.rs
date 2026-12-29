//! Saves pictures of every screen of an invented PC, with no window:
//! `cargo run -p tripwarden-ui --example preview -- <folder>`

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod samples;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    windows_only::main()
}

#[cfg(windows)]
mod windows_only {
    use crate::samples::{Demo, News};
    use std::{error::Error, path::PathBuf};
    use tripwarden_ui::{
        Act, Driver, Image, Painter, Waker,
        metrics::{DEFAULT_HEIGHT, DEFAULT_WIDTH, Dpi, MIN_WIDTH},
        screen::{Layout, State, Target},
        theme::{Color, Theme},
        view::*,
    };

    struct Shot {
        name: String,
        view: ScreenView,
        theme: Theme,
        /// In DIPs.
        size: (u32, u32),
        dpi: u32,
        state: State,
    }

    impl Shot {
        fn new(name: &str, view: ScreenView, dark: bool) -> Self {
            Self {
                name: name.into(),
                view,
                theme: Theme::new(dark, Color::rgb(0x0067c0)),
                size: (DEFAULT_WIDTH, DEFAULT_HEIGHT),
                dpi: 96,
                state: State::default(),
            }
        }
    }

    pub fn main() -> Result<(), Box<dyn Error>> {
        let folder = PathBuf::from(
            std::env::args_os()
                .nth(1)
                .ok_or("usage: preview <folder>")?,
        );
        std::fs::create_dir_all(&folder)?;
        let mut painter = Painter::new()?;
        for shot in shots() {
            let dpi = Dpi::new(shot.dpi);
            let [width, height] = [shot.size.0, shot.size.1].map(|side| side * shot.dpi / 96);
            painter.resize((width, height), dpi)?;
            let (width, height) = (shot.size.0 as f32, shot.size.1 as f32);
            let layout = Layout::new(&shot.view, width, height, &mut painter, None)?;
            painter.draw(&layout, &shot.theme, &shot.state)?;
            let path = folder.join(shot.name).with_extension("png");
            std::fs::write(&path, png(&painter.image()))?;
            println!("{}", path.display());
        }
        Ok(())
    }

    /// The invented PC once its lists were read.
    fn demo() -> Demo {
        let mut demo = Demo::new(Waker::default());
        demo.hear(News::Read);
        demo
    }

    fn findings(change: impl FnOnce(&mut Demo)) -> ScreenView {
        let mut demo = demo();
        change(&mut demo);
        demo.view(Page::Findings)
    }

    fn open(page: Page, card: u64) -> Act {
        let open = true;
        Act::Card { page, card, open }
    }

    fn shots() -> Vec<Shot> {
        let mut shots = Vec::new();
        for (dark, look) in [(false, "light"), (true, "dark")] {
            let mut add = |name: &str, view, scroll| {
                let mut shot = Shot::new(&format!("{name}-{look}"), view, dark);
                shot.state.scroll = scroll;
                shots.push(shot);
            };
            add("findings", findings(|_| {}), 0.0);
            add(
                "findings-open",
                findings(|demo| demo.act(open(Page::Findings, 41))),
                0.0,
            );
            add(
                "findings-observing",
                findings(|demo| demo.observe_only = true),
                0.0,
            );
            add(
                "findings-checking",
                findings(|demo| demo.hear(News::Progress(340))),
                0.0,
            );
            let mut demo = demo();
            add("quarantine", demo.view(Page::Quarantine), 0.0);
            add("ignored", demo.view(Page::Ignored), 0.0);
            add("settings", demo.view(Page::Settings), 0.0);
            add("settings-end", demo.view(Page::Settings), f32::MAX);
            demo.act(open(Page::History, 31));
            add("history", demo.view(Page::History), 0.0);
            add("history-end", demo.view(Page::History), f32::MAX);
        }

        let reading = Demo::new(Waker::default());
        shots.push(Shot::new(
            "reading-findings",
            reading.view(Page::Findings),
            false,
        ));
        shots.push(Shot::new(
            "reading-history",
            reading.view(Page::History),
            false,
        ));
        let mut stopped = demo();
        stopped.stopped = true;
        shots.push(Shot::new("stopped", stopped.view(Page::Findings), true));
        shots.push(Shot::new(
            "stopped-settings",
            stopped.view(Page::Settings),
            true,
        ));
        let empty = |page| {
            let mut demo = demo();
            for (page, card, button) in [
                (Page::Findings, 41, 3),
                (Page::Findings, 40, 3),
                (Page::Quarantine, 31, 6),
                (Page::Quarantine, 21, 6),
            ] {
                demo.act(Act::Press { page, card, button });
            }
            demo.view(page)
        };
        shots.push(Shot::new("empty-findings", empty(Page::Findings), false));
        shots.push(Shot::new(
            "empty-quarantine",
            empty(Page::Quarantine),
            false,
        ));

        let narrow = (MIN_WIDTH, DEFAULT_HEIGHT);
        for (name, page) in [
            ("narrow-history", Page::History),
            ("narrow-quarantine", Page::Quarantine),
            ("narrow-settings", Page::Settings),
        ] {
            shots.push(Shot {
                size: narrow,
                ..Shot::new(name, demo().view(page), false)
            });
        }
        shots.push(Shot {
            dpi: 144,
            ..Shot::new("settings-dark-150", demo().view(Page::Settings), true)
        });
        shots.push(Shot {
            state: State {
                hover: Some(Target::Details(41)),
                pressed: Some(Target::Details(41)),
                focus: Some(Target::Button {
                    card: 41,
                    button: 1,
                }),
                ..State::default()
            },
            ..Shot::new(
                "keyboard-and-mouse",
                findings(|demo| demo.act(Act::Group { open: true })),
                false,
            )
        });
        shots.push(Shot {
            state: State {
                hover: Some(Target::Switch(Setting::HashLists)),
                focus: Some(Target::Switch(Setting::ObserveOnly)),
                ..State::default()
            },
            ..Shot::new(
                "settings-keyboard-and-mouse",
                demo().view(Page::Settings),
                false,
            )
        });
        let contrast =
            Theme::with_high_contrast([0x000000, 0xffffff, 0x1aebff, 0x3ff23f].map(Color::rgb));
        for (name, page) in [
            ("contrast-findings", Page::Findings),
            ("contrast-settings", Page::Settings),
        ] {
            shots.push(Shot {
                theme: contrast,
                ..Shot::new(name, demo().view(page), true)
            });
        }
        shots.push(Shot::new("hostile", hostile(), false));
        shots
    }

    /// Names a program could choose to break the page.
    fn hostile() -> ScreenView {
        let mut view = findings(|demo| demo.act(open(Page::Findings, 41)));
        let name = "un-nome-lunghissimo-senza-spazi-".repeat(40);
        if let PageView::Findings(page) = &mut view.page {
            page.status.check = CheckView {
                label: "Riprova tra 40 s".into(),
                state: CheckState::Wait,
            };
            let card = &mut page.list.cards[0];
            card.summary = format!("“{name}.exe” è partito da una cartella insolita.");
            if let Some(details) = &mut card.details {
                details.timeline[0].text = format!("È partito “{name}.exe”.");
                let rows = &mut details.sections[0].rows;
                rows[0].value = format!(r"C:\Users\[utente]\{name}.exe");
                rows[1].value = "名前 שם اسم é́́́́ 🦀".into();
            }
        }
        view
    }

    /// An uncompressed PNG: big, but a few lines and no dependency.
    fn png(image: &Image) -> Vec<u8> {
        let mut rows = Vec::new();
        for row in image.rgb.chunks_exact(image.width as usize * 3) {
            rows.push(0);
            rows.extend_from_slice(row);
        }
        let mut data = vec![0x78, 0x01];
        let mut blocks = rows.chunks(0xffff).peekable();
        while let Some(block) = blocks.next() {
            let length = block.len() as u16;
            data.push(u8::from(blocks.peek().is_none()));
            data.extend(length.to_le_bytes());
            data.extend((!length).to_le_bytes());
            data.extend_from_slice(block);
        }
        let (mut a, mut b) = (1_u32, 0_u32);
        for &byte in &rows {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        data.extend((b << 16 | a).to_be_bytes());

        let mut header = Vec::new();
        header.extend(image.width.to_be_bytes());
        header.extend(image.height.to_be_bytes());
        header.extend([8, 2, 0, 0, 0]);
        let mut file = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, content) in [(b"IHDR", &header), (b"IDAT", &data), (b"IEND", &Vec::new())] {
            file.extend((content.len() as u32).to_be_bytes());
            let start = file.len();
            file.extend_from_slice(kind);
            file.extend_from_slice(content);
            let sum = crc32(&file[start..]);
            file.extend(sum.to_be_bytes());
        }
        file
    }

    fn crc32(bytes: &[u8]) -> u32 {
        !bytes.iter().fold(!0, |crc, &byte| {
            (0..8).fold(crc ^ u32::from(byte), |crc, _| {
                (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
            })
        })
    }
}
