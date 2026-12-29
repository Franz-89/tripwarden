use crate::{
    TextStyle,
    gfx::Graphics,
    image::Image,
    metrics::Dpi,
    screen::{Layout, Measure, Sheet, State},
    theme::Theme,
};
use windows::Win32::Graphics::Gdi::HDC;
use windows_core::Result;

/// Measures text and draws the screen in memory. It needs no window.
pub struct Painter {
    gfx: Graphics,
}

impl Painter {
    pub fn new() -> Result<Self> {
        Ok(Self {
            gfx: Graphics::new((1, 1), Dpi::new(0))?,
        })
    }

    /// For a question whose words must be the ones that are meant: with no font but those of
    /// Windows itself, that only administrators can change. Fails when they are not there.
    pub fn with_fonts_of_windows() -> Result<Self> {
        Ok(Self {
            gfx: Graphics::with_fonts_of_windows((1, 1), Dpi::new(0))?,
        })
    }

    /// `size` is in physical pixels, as a window reports it.
    pub fn resize(&mut self, size: (u32, u32), dpi: Dpi) -> Result<()> {
        self.gfx.resize(size, dpi)
    }

    pub fn draw(&mut self, layout: &Layout, theme: &Theme, state: &State) -> Result<()> {
        self.gfx.frame(theme, |gfx| layout.paint(gfx, theme, state))
    }

    /// The window of a decision.
    pub fn draw_sheet(&mut self, sheet: &Sheet, theme: &Theme, state: &State) -> Result<()> {
        self.gfx.frame(theme, |gfx| sheet.paint(gfx, theme, state))
    }

    /// Copies the last drawing to `dc`, the client area of a window.
    pub(crate) fn present(&self, dc: HDC) -> Result<()> {
        self.gfx.present(dc)
    }

    /// The names of the files whose fonts it drew with, which must all be of Windows.
    #[cfg(test)]
    pub(crate) fn font_files(&self) -> std::collections::BTreeSet<String> {
        self.gfx.font_files()
    }

    /// The last drawing as a picture.
    pub fn image(&mut self) -> Image {
        self.gfx.image()
    }
}

impl Measure for Painter {
    fn width(&mut self, text: &str, style: TextStyle) -> Result<f32> {
        self.gfx.measure(text, style)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        screen::{
            Target,
            tests::{card, findings, pages},
        },
        theme::Color,
        view::{CheckState, PageView, ScreenView},
    };

    fn draw(
        painter: &mut Painter,
        view: &ScreenView,
        size: (u32, u32),
        dpi: u32,
        (dark, scroll): (bool, f32),
    ) -> Image {
        let dpi = Dpi::new(dpi);
        painter.resize(size, dpi).unwrap();
        let [width, height] = [size.0, size.1].map(|side| dpi.dips(side as i32));
        let layout = Layout::new(view, width, height, painter, None).unwrap();
        let state = State {
            scroll,
            ..State::default()
        };
        let theme = Theme::new(dark, Color::rgb(0x0067c0));
        painter.draw(&layout, &theme, &state).unwrap();
        painter.image()
    }

    #[test]
    fn nothing_is_left_of_the_picture_before() {
        let mut painter = Painter::new().unwrap();
        for view in pages("setup.exe") {
            for dpi in [96, 144, 192, 96] {
                for look in [(false, 0.0), (true, 90.3), (true, f32::MAX)] {
                    let size = (640 * dpi / 96, 400 * dpi / 96);
                    let image = draw(&mut painter, &view, size, dpi, look);
                    assert_eq!((image.width, image.height), size);
                    assert_eq!(image.rgb.len() as u32, image.width * image.height * 3);
                    let mut fresh = Painter::new().unwrap();
                    assert!(image == draw(&mut fresh, &view, size, dpi, look));
                }
            }
        }
    }

    #[test]
    fn the_keyboard_is_seen_on_a_check_that_runs() {
        let mut view = findings(Vec::new());
        if let PageView::Findings(page) = &mut view.page {
            page.status.check.state = CheckState::Running {
                done: 5,
                total: 9,
                stop: None,
            };
        }
        let mut painter = Painter::new().unwrap();
        painter.resize((640, 400), Dpi::new(96)).unwrap();
        let layout = Layout::new(&view, 640.0, 400.0, &mut painter, None).unwrap();
        for theme in [
            Theme::new(false, Color::rgb(0x0067c0)),
            Theme::with_high_contrast(crate::theme::tests::BLACK),
        ] {
            let [with, without] = [Some(Target::Check), None].map(|focus| {
                let state = State {
                    focus,
                    ..State::default()
                };
                painter.draw(&layout, &theme, &state).unwrap();
                painter.image()
            });
            assert!(with != without, "high contrast: {}", theme.high_contrast);
        }
    }

    #[test]
    fn hostile_text_and_no_room_are_only_pictures() {
        let names = [
            "\u{202e}\u{0}\u{200b}\u{feff}\r\n\t".repeat(50),
            "e\u{301}\u{302}\u{303}".repeat(500),
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f466}".repeat(500),
        ];
        let mut painter = Painter::new().unwrap();
        for name in names {
            for view in pages(&name) {
                for size in [(0, 0), (1, 1), (30, 700), (640, 20), (640, 400)] {
                    draw(&mut painter, &view, size, 144, (true, 50.0));
                }
            }
        }
    }

    /// `cargo test -p tripwarden-ui --release -- --ignored --nocapture time_of`
    #[test]
    #[ignore = "prints times: only a release build says something"]
    fn time_of_a_frame_with_500_findings() {
        use std::time::{Duration, Instant};
        fn show(name: &str, mut times: Vec<Duration>) {
            times.sort_unstable();
            let (middle, last) = (times[times.len() / 2], times[times.len() - 1]);
            println!("{name}: median {middle:?}, slowest {last:?}");
        }
        let cards: Vec<_> = (0..500)
            .map(|id| card(id, &format!("program-{id}.exe")))
            .collect();
        let mut view = findings(cards);
        let mut painter = Painter::new().unwrap();
        painter.resize((1100, 720), Dpi::new(96)).unwrap();

        let mut layouts = Vec::new();
        for width in [1100.0, 1099.0, 1098.0] {
            let start = Instant::now();
            Layout::new(&view, width, 720.0, &mut painter, None).unwrap();
            layouts.push(start.elapsed());
        }
        println!("whole layout, first time {:?}", layouts.remove(0));
        show("whole layout, other widths", layouts);

        let mut layout = Layout::new(&view, 1100.0, 720.0, &mut painter, None).unwrap();
        let mut changes = Vec::new();
        for id in 1000..1050 {
            let mut next = view.clone();
            if let crate::view::PageView::Findings(page) = &mut next.page {
                page.list.cards.insert(0, card(id, "new.exe"));
            }
            let start = Instant::now();
            let before = Some((&view, &mut layout));
            let changed = Layout::new(&next, 1100.0, 720.0, &mut painter, before).unwrap();
            changes.push(start.elapsed());
            layout = changed;
            view = next;
        }
        show("layout after one new finding", changes);

        for dark in [false, true] {
            let theme = Theme::new(dark, Color::rgb(0x0067c0));
            let mut times = Vec::new();
            for step in 0..400 {
                let state = State {
                    scroll: step as f32 * layout.max_scroll / 400.0,
                    ..State::default()
                };
                let start = Instant::now();
                painter.draw(&layout, &theme, &state).unwrap();
                times.push(start.elapsed());
            }
            show(if dark { "dark frame" } else { "light frame" }, times);
        }
    }
}
