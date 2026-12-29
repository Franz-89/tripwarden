//! Draws a [`Layout`]: the cards first, then the floating bars over them.
use super::{Block, ControlPiece, Ink, Layout, Look, Opening, Sheet, State, Target, TextPiece};
use crate::{
    TextStyle,
    gfx::Graphics,
    metrics::{self as m, Point, Rect},
    theme::{Color, Theme},
    view::{Level, Mark, Tone},
};
use windows_core::Result;

impl Theme {
    fn level(&self, level: Level) -> Color {
        match level {
            Level::High => self.warning,
            Level::Review => self.review,
            Level::Info => self.secondary,
        }
    }

    fn ink(&self, ink: Ink) -> Color {
        match ink {
            Ink::Text => self.text,
            Ink::Secondary => self.secondary,
            Ink::Level(level) => self.level(level),
        }
    }

    fn mark(&self, mark: Mark) -> Color {
        match mark {
            Mark::Level(level) => self.level(level),
            Mark::Tone(Tone::Good) => self.good,
            Mark::Tone(Tone::Attention) => self.review,
            Mark::Tone(Tone::Bad) => self.warning,
            Mark::Tone(Tone::Off) => self.disabled,
        }
    }
}

impl Layout {
    pub(crate) fn paint(&self, gfx: &mut Graphics, theme: &Theme, state: &State) -> Result<()> {
        self.paint_content(gfx, theme, state)?;
        self.paint_top(gfx, theme, state)?;
        self.veil(gfx, self.viewport.bottom, self.height, &[self.footer]);
        gfx.glass(self.footer, self.footer.height() / 2.0);
        match &self.footer_text {
            Some(text) => text.paint(gfx, theme, 0.0),
            None => Ok(()),
        }
    }

    /// The cards and the scrollbar.
    fn paint_content(&self, gfx: &mut Graphics, theme: &Theme, state: &State) -> Result<()> {
        // Whole pixels, or lines would jump apart by one while scrolling.
        let state = &State {
            scroll: gfx.snap(self.clamp_scroll(state.scroll)),
            opening: state.opening.map(|opening| Opening {
                missing: gfx.snap(opening.missing),
                ..opening
            }),
            ..*state
        };
        for (block, place) in self.placed(state) {
            // A margin for the focus ring.
            let reach = place.expand(2.0 * m::FOCUS);
            if reach.bottom > 0.0 && reach.top < self.height {
                block.paint(gfx, theme, state, place)?;
            }
        }
        if let Some(bar) = self.scrollbar(state.scroll) {
            let held = state.pressed == Some(Target::Scrollbar);
            let active = held || state.hover == Some(Target::Scrollbar);
            let width = if active { m::SCROLL_HOVER } else { m::SCROLL };
            let thumb = Rect {
                left: bar.thumb.right - width,
                ..bar.thumb
            };
            let color = if active {
                theme.secondary
            } else {
                theme.border
            };
            gfx.fill(thumb, color);
        }
        Ok(())
    }

    /// Clears a strip of the window around the floating shapes, which still show what is
    /// beneath them.
    fn veil(&self, gfx: &mut Graphics, top: f32, bottom: f32, shapes: &[Rect]) {
        let mut x = 0.0;
        for shape in shapes {
            gfx.restore_ambient(Rect::new(x, top, shape.left, bottom));
            gfx.restore_ambient(Rect::new(shape.left, top, shape.right, shape.top));
            gfx.restore_ambient(Rect::new(shape.left, shape.bottom, shape.right, bottom));
            x = shape.right;
        }
        gfx.restore_ambient(Rect::new(x, top, self.width, bottom));
    }

    fn paint_top(&self, gfx: &mut Graphics, theme: &Theme, state: &State) -> Result<()> {
        self.veil(gfx, 0.0, self.viewport.top, &[self.capsule, self.gear]);
        let r = self.capsule.height() / 2.0;
        gfx.glass(self.capsule, r);
        if !theme.dark && !theme.high_contrast {
            // A darker track lets the white lens read as raised.
            gfx.round(self.capsule, r, Color::rgb(0), 0.04);
        }
        let selected = self.selected_tab.and_then(|index| self.tabs.get(index));
        for tab in &self.tabs {
            let target = Some(Target::Tab(tab.page));
            if state.hover == target && selected.is_none_or(|selected| selected.page != tab.page) {
                gfx.hover(tab.rect, r - m::LENS_PAD);
            }
        }
        if let Some(tab) = selected {
            gfx.lens(state.lens.unwrap_or(tab.rect), r - m::LENS_PAD);
        }
        for tab in &self.tabs {
            let ink = if selected.is_some_and(|selected| selected.page == tab.page) {
                theme.on_lens()
            } else {
                theme.ink(tab.label.ink)
            };
            tab.label.paint_with(gfx, ink, 0.0)?;
            if let Some(badge) = &tab.badge {
                let fill = theme.ink(badge.ink);
                gfx.round(badge.rect, badge.rect.height() / 2.0, fill, 1.0);
                gfx.text(&badge.text, badge.rect, badge.style, theme.background)?;
            }
        }
        gfx.glass(self.gear, r);
        if self.selected_tab.is_none() {
            gfx.lens(self.gear.inset(m::LENS_PAD, m::LENS_PAD), r - m::LENS_PAD);
        }
        if state.hover == Some(Target::Settings) {
            gfx.hover(self.gear, r);
        }
        let ink = if self.selected_tab.is_none() {
            theme.on_lens()
        } else {
            theme.text
        };
        gear(gfx, self.gear, ink)?;
        for tab in &self.tabs {
            if state.focus == Some(Target::Tab(tab.page)) {
                gfx.focus_ring(tab.rect, r - m::LENS_PAD);
            }
        }
        if state.focus == Some(Target::Settings) {
            gfx.focus_ring(self.gear, r);
        }
        Ok(())
    }
}

impl Sheet {
    pub(crate) fn paint(&self, gfx: &mut Graphics, theme: &Theme, state: &State) -> Result<()> {
        self.page.paint_content(gfx, theme, state)?;
        let (top, bottom) = (self.page.viewport.bottom, self.page.height);
        self.page.veil(gfx, top, bottom, &[]);
        gfx.hairline(Rect::new(0.0, top, self.page.width, bottom), theme.border);
        if !self.at_the_end(state.scroll) {
            // There is more to read before confirming.
            let (left, middle) = (m::EDGE + m::CHEVRON, (top + bottom) / 2.0);
            let side = 1.4 * m::CHEVRON;
            let arrow = Rect::new(left, middle - side / 2.0, left + side, middle + side / 2.0);
            chevron(gfx, arrow, true, theme.text)?;
        }
        for button in &self.buttons {
            button.paint(gfx, theme, state, 0.0)?;
        }
        Ok(())
    }
}

impl TextPiece {
    fn paint(&self, gfx: &mut Graphics, theme: &Theme, down: f32) -> Result<()> {
        self.paint_with(gfx, theme.ink(self.ink), down)
    }

    fn paint_with(&self, gfx: &mut Graphics, ink: Color, down: f32) -> Result<()> {
        let rect = self.rect.down(down);
        // Accents piled up on purpose must not reach the lines around.
        gfx.clip(rect.inset(-2.0, 0.0), |gfx| {
            gfx.text(&self.text, rect, self.style, ink)
        })
    }
}

impl Block {
    /// `place` is lower than the block is high while the card opens.
    fn paint(&self, gfx: &mut Graphics, theme: &Theme, state: &State, place: Rect) -> Result<()> {
        if !self.bare {
            gfx.card(place);
        }
        if self.target.is_some() && state.hover == self.target {
            gfx.hover(place, m::CARD_RADIUS);
        }
        if place.height() < self.rect.height() {
            let inside = place.inset(1.0, 1.0);
            gfx.clip(inside, |gfx| self.contents(gfx, theme, state, place.top))?;
        } else {
            self.contents(gfx, theme, state, place.top)?;
        }
        if self.target.is_some() && state.focus == self.target {
            gfx.focus_ring(place, m::CARD_RADIUS);
        }
        Ok(())
    }

    fn contents(&self, gfx: &mut Graphics, theme: &Theme, state: &State, top: f32) -> Result<()> {
        if let Some((dot, mark)) = self.dot {
            let dot = dot.down(top);
            gfx.round(dot, dot.width() / 2.0, theme.mark(mark), 1.0);
        }
        if let Some((arrow, open)) = self.chevron {
            chevron(gfx, arrow.down(top), open, theme.secondary)?;
        }
        for rule in &self.rules {
            // One pixel at every DPI.
            gfx.hairline(rule.down(top), theme.border);
        }
        for track in &self.tracks {
            gfx.track(track.down(top));
        }
        for text in &self.texts {
            text.paint(gfx, theme, top)?;
        }
        for control in &self.controls {
            control.paint(gfx, theme, state, top)?;
        }
        Ok(())
    }
}

impl ControlPiece {
    fn paint(&self, gfx: &mut Graphics, theme: &Theme, state: &State, top: f32) -> Result<()> {
        let rect = self.rect.down(top);
        let target = Some(self.target);
        let hover = self.enabled && state.hover == target;
        let pressed = self.enabled && state.pressed == target;
        let mut ink = if !self.enabled {
            theme.disabled
        } else if theme.high_contrast && (hover || pressed) {
            theme.on_accent
        } else {
            theme.button_text
        };
        let mut radius = m::BUTTON_RADIUS;
        let mut covered = None;
        let inside = rect.inset(4.0, 0.0);
        match self.look {
            Look::Plain => gfx.button(rect, hover, pressed),
            Look::Main => {
                gfx.button(rect, hover, pressed);
                if self.enabled {
                    gfx.outline(rect, radius, theme.accent);
                }
            }
            Look::Progress(progress) => {
                ink = theme.button_text;
                gfx.button(rect, false, false);
                let done = Rect {
                    right: rect.left + rect.width() * progress,
                    ..rect
                };
                if theme.high_contrast {
                    covered = Some(done);
                } else {
                    let alpha = if theme.dark { 0.30 } else { 0.22 };
                    gfx.clip(done, |gfx| {
                        gfx.round(rect, radius, theme.accent, alpha);
                        Ok(())
                    })?;
                }
            }
            Look::Option { selected } => {
                radius = rect.height() / 2.0;
                if self.enabled {
                    ink = if selected {
                        theme.on_lens()
                    } else {
                        theme.text
                    };
                }
                if selected && theme.high_contrast && !self.enabled {
                    gfx.outline(rect, radius, theme.disabled);
                } else if selected {
                    gfx.lens(rect, radius);
                } else if hover {
                    gfx.hover(rect, radius);
                }
            }
            Look::Switch { on } => {
                radius = rect.height() / 2.0;
                if hover {
                    gfx.hover(self.area.down(top).inset(0.0, 2.0), m::BUTTON_RADIUS);
                }
                let progress = match state.knob {
                    Some((setting, progress)) if self.target == Target::Switch(setting) => progress,
                    _ => f32::from(u8::from(on)),
                };
                gfx.toggle(rect, on, progress, hover, self.enabled);
            }
        }
        gfx.text(&self.label, inside, TextStyle::Center, ink)?;
        if let Some(done) = covered {
            // The label again, in the colour for what is behind it here.
            gfx.clip(done, |gfx| {
                gfx.round(rect, radius, theme.accent, 1.0);
                gfx.text(&self.label, inside, TextStyle::Center, theme.on_accent)
            })?;
        }
        if state.focus == target {
            gfx.focus_ring(rect, radius);
        }
        Ok(())
    }
}

fn chevron(gfx: &mut Graphics, rect: Rect, open: bool, color: Color) -> Result<()> {
    let (x, y) = (
        (rect.left + rect.right) / 2.0,
        (rect.top + rect.bottom) / 2.0,
    );
    let (long, short) = (rect.width() / 3.0, rect.width() / 6.0);
    let point = |along: f32, across: f32| {
        if open {
            Point {
                x: x + along,
                y: y + across,
            }
        } else {
            Point {
                x: x + across,
                y: y + along,
            }
        }
    };
    let tip = point(0.0, short);
    gfx.line(point(-long, -short), tip, 1.5, color)?;
    gfx.line(tip, point(long, -short), 1.5, color)
}

fn gear(gfx: &mut Graphics, rect: Rect, color: Color) -> Result<()> {
    if gfx.has_icon_font() {
        // The Windows settings glyph.
        return gfx.text("\u{E713}", rect, TextStyle::Icon, color);
    }
    // A cog: a ring with a hole and eight short, wide teeth.
    let (x, y) = (
        (rect.left + rect.right) / 2.0,
        (rect.top + rect.bottom) / 2.0,
    );
    for ring in [5.2, 4.2] {
        gfx.outline(
            Rect::new(x - ring, y - ring, x + ring, y + ring),
            ring,
            color,
        );
    }
    for step in 0..8 {
        let (sin, cos) = (step as f32 * std::f32::consts::FRAC_PI_4).sin_cos();
        let tooth = |r: f32| Point {
            x: x + cos * r,
            y: y + sin * r,
        };
        gfx.line(tooth(5.6), tooth(8.2), 3.0, color)?;
    }
    Ok(())
}
