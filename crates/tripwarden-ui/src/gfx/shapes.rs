// From RustTaskManager, by the same author and under the same licence.
//! The controls of the design, drawn from rounded shapes.
use super::{Graphics, Px, glass, pixel};
use crate::{
    metrics::{BUTTON_RADIUS, CARD_RADIUS, FOCUS, Rect},
    theme::Color,
};

const KNOB_INSET: f32 = 2.0;
const DISABLED_ALPHA: f32 = 0.4;

impl Graphics {
    /// A floating glass capsule or panel over what is already drawn.
    pub(crate) fn glass(&mut self, rect: Rect, radius: f32) {
        let area = self.to_pixels(rect);
        self.material.draw(
            &mut self.surface,
            area,
            self.clip,
            self.dpi.pixels(radius),
            self.dpi,
        );
    }

    pub(crate) fn restore_ambient(&mut self, rect: Rect) {
        let area = self.to_pixels(rect).intersect(self.clip);
        self.material.restore(&mut self.surface, area);
    }

    pub(crate) fn round(&mut self, rect: Rect, r: f32, color: Color, alpha: f32) {
        self.shape(rect, r, color, alpha, 0);
    }

    pub(crate) fn outline(&mut self, rect: Rect, r: f32, color: Color) {
        self.shape(rect, r, color, 1.0, 1);
    }

    fn shape(&mut self, rect: Rect, r: f32, color: Color, alpha: f32, stroke: i32) {
        let area = self.to_pixels(rect);
        let radius = self.dpi.pixels(r);
        glass::rounded(
            &mut self.surface.as_canvas(),
            area,
            self.clip,
            radius,
            pixel(color),
            (255.0 * alpha).round() as u32,
            stroke,
        );
    }

    pub(crate) fn card(&mut self, rect: Rect) {
        let t = self.material.theme();
        self.round(rect, CARD_RADIUS, t.surface, 1.0);
        self.outline(rect, CARD_RADIUS, t.border);
    }

    pub(crate) fn button(&mut self, rect: Rect, hover: bool, pressed: bool) {
        let t = self.material.theme();
        let fill = if pressed && !t.high_contrast {
            t.hover.mix(t.text, 0.08)
        } else if hover || pressed {
            t.hover
        } else {
            t.button
        };
        self.round(rect, BUTTON_RADIUS, fill, 1.0);
        self.outline(rect, BUTTON_RADIUS, t.border);
    }

    /// Keyboard focus: a 2 DIP accent ring separated from `rect` by 2 DIP.
    pub(crate) fn focus_ring(&mut self, rect: Rect, r: f32) {
        let pad = 2.0 * FOCUS;
        let stroke = self.dpi.pixels(FOCUS).max(1);
        self.shape(
            rect.expand(pad),
            r + pad,
            self.material.theme().accent,
            1.0,
            stroke,
        );
    }

    /// The neutral pill under the pointer.
    pub(crate) fn hover(&mut self, rect: Rect, r: f32) {
        let t = self.material.theme();
        if t.high_contrast {
            self.outline(rect, r, t.accent);
        } else {
            let tone = Color::rgb(if t.dark { 0xffffff } else { 0 });
            self.round(rect, r, tone, 0.06);
        }
    }

    /// The capsule behind the options of a segmented control.
    pub(crate) fn track(&mut self, rect: Rect) {
        let t = self.material.theme();
        let r = rect.height() / 2.0;
        if t.high_contrast {
            self.outline(rect, r, t.text);
        } else if t.dark {
            self.round(rect, r, Color::rgb(0xffffff), 0.06);
        } else {
            self.round(rect, r, Color::rgb(0), 0.05);
        }
    }

    /// A pill switch; `progress` slides the knob from the left end, 0, to the right one, 1.
    pub(crate) fn toggle(
        &mut self,
        rect: Rect,
        on: bool,
        progress: f32,
        hover: bool,
        enabled: bool,
    ) {
        let t = self.material.theme();
        let r = rect.height() / 2.0;
        // Mixed with what is beneath, a colour of Windows would no longer be one.
        let alpha = if enabled || t.high_contrast {
            1.0
        } else {
            DISABLED_ALPHA
        };
        let mut fill = if on { t.accent } else { t.border };
        let mut knob = if on { t.on_accent } else { t.secondary };
        if t.high_contrast {
            let ink = if enabled { t.text } else { t.disabled };
            (fill, knob) = match (on, enabled) {
                (true, true) => (t.accent, t.on_accent),
                (true, false) => (ink, t.background),
                (false, _) => (t.background, ink),
            };
        } else if hover && enabled {
            fill = fill.mix(t.text, 0.15);
        }
        self.round(rect, r, fill, alpha);
        if t.high_contrast {
            self.outline(rect, r, if enabled { t.text } else { t.disabled });
        }
        let radius = r - KNOB_INSET;
        let travel = (rect.width() - rect.height()).max(0.0);
        let x = rect.left + r + travel * progress.clamp(0.0, 1.0);
        let y = rect.top + r;
        let place = Rect::new(x - radius, y - radius, x + radius, y + radius);
        self.round(place, radius, knob, alpha);
    }

    /// The raised pill inside a segmented control. What is on it is in [`Theme::on_lens`].
    ///
    /// [`Theme::on_lens`]: crate::theme::Theme::on_lens
    pub(crate) fn lens(&mut self, rect: Rect, r: f32) {
        let t = self.material.theme();
        if t.high_contrast {
            self.round(rect, r, t.accent, 1.0);
        } else if t.dark {
            self.round(rect, r, Color::rgb(0xffffff), 0.13);
            let area = self.to_pixels(rect);
            let radius = glass::limit_radius(area, self.dpi.pixels(r));
            let inner = Px {
                left: area.left + 1,
                top: area.top + 1,
                right: area.right - 1,
                bottom: area.bottom - 1,
            };
            let clip = Px {
                bottom: self.clip.bottom.min(area.top + 1 + radius.max(2)),
                ..self.clip
            };
            glass::rounded(
                &mut self.surface.as_canvas(),
                inner,
                clip,
                radius - 1,
                0xffffff,
                46,
                1,
            );
        } else {
            let area = self.to_pixels(rect);
            let radius = glass::limit_radius(area, self.dpi.pixels(r));
            let (spread, offset) = (self.dpi.pixels(4.0), self.dpi.pixels(1.0));
            self.material.shadow(
                &mut self.surface.as_canvas(),
                area,
                self.clip,
                radius,
                spread,
                offset,
                0.12,
            );
            self.round(rect, r, Color::rgb(0xffffff), 0.96);
            self.shape(rect, r, Color::rgb(0x0c1a33), 0.08, 1);
        }
    }
}
