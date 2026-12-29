// From RustTaskManager, by the same author and under the same licence.
//! The window's own state: its size, its colours, its drawing.
use crate::{
    args::Goal,
    driver::{Driver, Waker},
    metrics::{Dpi, Point},
    painter::Painter,
    theme::Theme,
    ui::{Around, Key, Ui},
    uia::{self, Bridge, News, Reader},
    view::{Page, PageView, StatusView, Theme as ThemePreference},
    window,
};
use std::{sync::Arc, time::Instant};
use windows::Win32::Graphics::Gdi::HDC;
use windows_core::Result;
use windows_sys::Win32::Foundation::HWND;

/// Where the window is, in the coordinates of Windows, for the caller to remember.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub maximized: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Geometry {
    pub(crate) size: (u32, u32),
    pub(crate) dpi: Dpi,
    pub(crate) minimized: bool,
}

impl Geometry {
    pub(crate) fn dips(&self) -> (f32, f32) {
        let side = |pixels: u32| self.dpi.dips(i32::try_from(pixels).unwrap_or(i32::MAX));
        (side(self.size.0), side(self.size.1))
    }
}

pub(crate) struct App {
    window: HWND,
    driver: Box<dyn Driver>,
    waker: Waker,
    painter: Painter,
    ui: Ui,
    preference: ThemePreference,
    theme: Theme,
    geometry: Geometry,
    /// The DPI at which the texts were measured.
    measured: Dpi,
    /// The painter holds the present screen.
    drawn: bool,
    /// Something changed while the window was minimised.
    stale: bool,
    timer: bool,
    reader: Reader,
    /// The layout that the reader knows.
    read: u64,
    /// The state of the PC that the reader was told.
    told: Option<StatusView>,
}

impl App {
    pub(crate) fn new(window: HWND, driver: Box<dyn Driver>, waker: Waker) -> Result<Self> {
        let geometry = window::geometry(window);
        let mut painter = Painter::new()?;
        painter.resize(geometry.size, geometry.dpi)?;
        let preference = driver.theme();
        let theme = Theme::current(preference);
        theme.apply_title_bar(window);
        Ok(Self {
            window,
            ui: Ui::new(&*driver, &mut painter, geometry.dips())?,
            driver,
            waker,
            painter,
            preference,
            theme,
            geometry,
            measured: geometry.dpi,
            drawn: false,
            stale: false,
            timer: false,
            reader: Reader::default(),
            read: 0,
            told: None,
        })
    }

    pub(crate) fn background(&self) -> u32 {
        self.theme.background.colorref()
    }

    /// Lets something happen in the interface, then shows what changed.
    fn run<T>(&mut self, happen: impl FnOnce(&mut Ui, &mut Around<'_>) -> Result<T>) -> Option<T> {
        let mut around = Around {
            driver: &mut *self.driver,
            measure: &mut self.painter,
            now: Instant::now(),
            motion: self.theme.motion && !self.geometry.minimized,
        };
        let done = happen(&mut self.ui, &mut around).ok();
        if done.is_none() {
            // Text could not be measured: start again with a new painter.
            self.restart();
        }
        self.after();
        done
    }

    fn after(&mut self) {
        let preference = self.driver.theme();
        if preference != self.preference {
            self.preference = preference;
            self.on_setting_change();
        }
        if self.ui.take_changes() {
            self.drawn = false;
            window::invalidate(self.window);
        }
        let timer = self.ui.animating();
        if timer != self.timer {
            self.timer = timer;
            window::animation_timer(self.window, timer);
        }
        self.inform(false);
    }

    fn tree(&self) -> uia::Tree {
        let ui = &self.ui;
        let mut tree = uia::page(ui.view(), ui.layout(), &self.driver.labels());
        tree.view = self.look(tree.view);
        tree
    }

    fn look(&self, view: uia::View) -> uia::View {
        uia::View {
            scroll: self.ui.state().scroll,
            focus: self.ui.focus(),
            ..view
        }
    }

    /// Tells the reader, if there is one, what is on the screen now. `news` when something may
    /// have happened that this page does not show.
    fn inform(&mut self, news: bool) {
        let Some(bridge) = self.reader.bridge() else {
            return;
        };
        let generation = self.ui.generation();
        if std::mem::replace(&mut self.read, generation) != generation {
            let tree = self.tree();
            self.reader.show(tree, self.geometry.dpi);
        } else {
            let view = self.look(bridge.view());
            self.reader.look(view);
        }
        if news
            && let Some(status) = self.status()
            && let Some(before) = self.told.replace(status)
            && let Some(now) = &self.told
            && let Some(text) = uia::news(&before, now)
        {
            self.reader.say(text);
        }
        self.reader.post();
    }

    fn status(&self) -> Option<StatusView> {
        match self.driver.view(Page::Findings).page {
            PageView::Findings(page) => Some(page.status),
            _ => None,
        }
    }

    /// A screen reader asks what is in the window.
    pub(crate) fn reader(&mut self) -> Option<Arc<Bridge>> {
        if !self.reader.is_there() {
            let tree = self.tree();
            self.read = self.ui.generation();
            self.told = self.status();
            self.reader.arrive(self.window, self.geometry.dpi, tree);
        }
        self.reader.bridge()
    }

    /// The reader asked for something to be done.
    pub(crate) fn serve(&mut self) {
        let Some(bridge) = self.reader.bridge() else {
            return;
        };
        for act in bridge.acts() {
            self.run(|ui, around| ui.serve(act, around));
        }
    }

    pub(crate) fn news(&mut self) -> Option<News> {
        self.reader.news()
    }

    /// The keyboard came to the window.
    pub(crate) fn keyboard(&mut self) {
        self.reader.focus();
    }

    pub(crate) fn part(&mut self) -> Option<Arc<Bridge>> {
        self.reader.end()
    }

    fn restart(&mut self) {
        if let Ok(painter) = Painter::new() {
            self.painter = painter;
        }
        let Geometry { size, dpi, .. } = self.geometry;
        let ready = self.painter.resize(size, dpi);
        let sides = self.geometry.dips();
        let _ = ready.and_then(|()| {
            self.ui
                .resize(&mut self.painter, sides, true, Instant::now())
        });
        self.drawn = false;
    }

    /// Puts the present screen in `dc`. Returns whether it could.
    pub(crate) fn paint(&mut self, dc: HDC) -> bool {
        for _ in 0..2 {
            if !self.drawn {
                let (layout, state) = (self.ui.layout(), self.ui.state());
                self.drawn = self.painter.draw(layout, &self.theme, state).is_ok();
            }
            if self.drawn {
                return self.painter.present(dc).is_ok();
            }
            self.restart();
        }
        false
    }

    pub(crate) fn on_geometry(&mut self) {
        let next = window::geometry(self.window);
        if next == self.geometry {
            return;
        }
        self.geometry = next;
        if next.minimized {
            self.ui.animate(Instant::now(), false);
            self.after();
            return;
        }
        let fresh = std::mem::replace(&mut self.measured, next.dpi) != next.dpi;
        let sides = next.dips();
        let stale = std::mem::take(&mut self.stale);
        let resized = self.painter.resize(next.size, next.dpi);
        self.run(|ui, around| {
            resized?;
            ui.resize(around.measure, sides, fresh, around.now)?;
            if stale {
                ui.refresh(around)?;
            }
            Ok(())
        });
    }

    pub(crate) fn on_setting_change(&mut self) {
        let theme = Theme::current(self.preference);
        if theme == self.theme {
            return;
        }
        self.theme = theme;
        theme.apply_title_bar(self.window);
        window::redraw_title_bar(self.window);
        self.ui.animate(Instant::now(), false);
        self.ui.redraw();
        self.after();
    }

    /// The driver has news.
    pub(crate) fn on_wake(&mut self) {
        self.waker.answered();
        // Also when minimised, or the letters would pile up.
        if !self.driver.woken() {
            return;
        }
        if self.geometry.minimized {
            self.stale = true;
        } else {
            self.run(|ui, around| ui.refresh(around));
            self.inform(true);
        }
    }

    /// Shows what the window was opened for.
    pub(crate) fn open(&mut self, goal: Goal) {
        self.run(|ui, around| ui.open(goal, around));
    }

    pub(crate) fn on_timer(&mut self) {
        self.ui.animate(Instant::now(), self.theme.motion);
        self.after();
    }

    pub(crate) fn pointer_moved(&mut self, point: Point) {
        self.ui.pointer_moved(point);
        self.after();
    }

    pub(crate) fn pointer_left(&mut self) {
        self.ui.pointer_left();
        self.after();
    }

    /// Returns whether to follow the mouse outside the window.
    pub(crate) fn press(&mut self, point: Point) -> bool {
        let held = self.ui.press(point, Instant::now());
        self.after();
        held
    }

    pub(crate) fn release(&mut self, point: Point) {
        self.run(|ui, around| ui.release(point, around));
    }

    pub(crate) fn cancel(&mut self) {
        self.ui.cancel();
        self.after();
    }

    pub(crate) fn wheel(&mut self, delta: i16, lines: Option<u32>) {
        self.ui.wheel(delta, lines);
        self.after();
    }

    pub(crate) fn key(&mut self, key: Key) -> bool {
        self.run(|ui, around| ui.key(key, around)).unwrap_or(true)
    }
}
