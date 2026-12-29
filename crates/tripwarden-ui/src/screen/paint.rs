//! Draws a [`Layout`]: the cards first, then the floating bars over them.
use super::{Block, ButtonPiece, Dot, Ink, Layout, State, Target, TextPiece};
use crate::{
    TextStyle,
    gfx::Graphics,
    metrics::{self as m, Point, Rect},
    theme::{Color, Theme},
    view::{Level, Tone},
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

    fn dot(&self, dot: Dot) -> Color {
        match dot {
            Dot::Level(level) => self.level(level),
            Dot::Tone(Tone::Good) => self.good,
            Dot::Tone(Tone::Attention) => self.review,
            Dot::Tone(Tone::Bad) => self.warning,
            Dot::Tone(Tone::Off) => self.disabled,
        }
    }
}

impl Layout {
    pub(crate) fn paint(&self, gfx: &mut Graphics, theme: &Theme, state: &State) -> Result<()> {
        // Whole pixels, or lines would jump apart by one while scrolling.
        let scroll = gfx.snap(self.clamp_scroll(state.scroll));
        for block in &self.blocks {
            // A margin for the focus ring.
            let place = block.rect.down(-scroll).expand(2.0 * m::FOCUS);
            if place.bottom > 0.0 && place.top < self.height {
                block.paint(gfx, theme, state, scroll)?;
            }
        }
        if let Some(bar) = self.scrollbar(scroll) {
            let active = state.hover == Some(Target::Scrollbar);
            let width = if active { m::SCROLL_HOVER } else { m::SCROLL };
            let thumb = Rect {
                left: bar.thumb.right - width,
                ..bar.thumb
            };
            gfx.fill(
                thumb,
                if active {
                    theme.secondary
                } else {
                    theme.border
                },
            );
        }
        self.paint_top(gfx, theme, state)?;
        self.veil(gfx, self.viewport.bottom, self.height, &[self.footer]);
        gfx.glass(self.footer, self.footer.height() / 2.0);
        self.footer_text.paint(gfx, theme, 0.0)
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
        for (index, tab) in self.tabs.iter().enumerate() {
            let target = Some(Target::Tab(index));
            if index == self.selected_tab {
                gfx.lens(tab.rect, r - m::LENS_PAD);
            } else if state.hover == target {
                gfx.hover(tab.rect, r - m::LENS_PAD);
            }
            tab.label.paint(gfx, theme, 0.0)?;
            if let Some(badge) = &tab.badge {
                let fill = theme.ink(badge.ink);
                gfx.round(badge.rect, badge.rect.height() / 2.0, fill, 1.0);
                gfx.text(&badge.text, badge.rect, badge.style, theme.background)?;
            }
        }
        gfx.glass(self.gear, r);
        if state.hover == Some(Target::Settings) {
            gfx.hover(self.gear, r);
        }
        gear(gfx, self.gear, theme.text)?;
        for (index, tab) in self.tabs.iter().enumerate() {
            if state.focus == Some(Target::Tab(index)) {
                gfx.focus_ring(tab.rect, r - m::LENS_PAD);
            }
        }
        if state.focus == Some(Target::Settings) {
            gfx.focus_ring(self.gear, r);
        }
        Ok(())
    }
}

impl TextPiece {
    fn paint(&self, gfx: &mut Graphics, theme: &Theme, scroll: f32) -> Result<()> {
        let rect = self.rect.down(-scroll);
        let ink = theme.ink(self.ink);
        // Accents piled up on purpose must not reach the lines around.
        gfx.clip(rect.inset(-2.0, 0.0), |gfx| {
            gfx.text(&self.text, rect, self.style, ink)
        })
    }
}

impl Block {
    fn paint(&self, gfx: &mut Graphics, theme: &Theme, state: &State, scroll: f32) -> Result<()> {
        let rect = self.rect.down(-scroll);
        gfx.card(rect);
        if self.target.is_some() && state.hover == self.target {
            gfx.hover(rect, m::CARD_RADIUS);
        }
        if let Some((dot, kind)) = self.dot {
            let dot = dot.down(-scroll);
            gfx.round(dot, dot.width() / 2.0, theme.dot(kind), 1.0);
        }
        if let Some((arrow, open)) = self.chevron {
            chevron(gfx, arrow.down(-scroll), open, theme.secondary)?;
        }
        for rule in &self.rules {
            // One pixel at every DPI.
            gfx.hairline(rule.down(-scroll), theme.border);
        }
        for text in &self.texts {
            text.paint(gfx, theme, scroll)?;
        }
        for button in &self.buttons {
            button.paint(gfx, theme, state, scroll)?;
        }
        if self.target.is_some() && state.focus == self.target {
            gfx.focus_ring(rect, m::CARD_RADIUS);
        }
        Ok(())
    }
}

impl ButtonPiece {
    fn paint(&self, gfx: &mut Graphics, theme: &Theme, state: &State, scroll: f32) -> Result<()> {
        let rect = self.rect.down(-scroll);
        let target = Some(self.target);
        gfx.button(rect, self.enabled && state.hover == target);
        if let Some(progress) = self.progress {
            let done = Rect {
                right: rect.left + rect.width() * progress,
                ..rect
            };
            let alpha = if theme.dark { 0.30 } else { 0.22 };
            gfx.clip(done, |gfx| {
                gfx.round(rect, m::BUTTON_RADIUS, theme.accent, alpha);
                Ok(())
            })?;
        }
        if self.main && self.enabled {
            gfx.outline(rect, m::BUTTON_RADIUS, theme.accent);
        }
        let ink = if self.enabled || self.progress.is_some() {
            theme.text
        } else {
            theme.disabled
        };
        gfx.text(&self.label, rect.inset(4.0, 0.0), TextStyle::Center, ink)?;
        if state.focus == target {
            gfx.focus_ring(rect, m::BUTTON_RADIUS);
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
