// From RustTaskManager, by the same author and under the same licence.
//! Software materials. Only small, quarter-resolution samples survive a frame.
//! The live DIB is both the source of the glass and the destination of compositing.
use super::{
    backdrop::{Key, Layer, Scratch, downsample},
    edge::{Rim, Shadow},
    surface::{Canvas, Px, Surface, blend, pixel},
};
use crate::{metrics::Dpi, theme::Theme};

#[derive(Default)]
pub(super) struct Material {
    theme: Option<Theme>,
    ramp: Vec<u32>,
    offsets: Vec<usize>,
    layers: Vec<Layer>,
    scratch: Scratch,
    shadows: Vec<Shadow>,
    quads: Vec<(i32, Vec<u8>)>,
    rims: Vec<Rim>,
}

impl Material {
    pub(super) fn theme(&self) -> Theme {
        self.theme.expect("inside frame")
    }

    pub(super) fn begin(&mut self, width: u32, height: u32, theme: Theme) {
        if self.theme != Some(theme) {
            *self = Self {
                theme: Some(theme),
                ..Self::default()
            };
            // A diagonal gradient is a one-row bitmap. Varying the start of the
            // scanline gives a corner glow without a window-sized background.
            let (w, h) = (width as usize, height as usize);
            self.ramp = (0..2 * w)
                .map(|x| {
                    let t = x as f32 / (2 * w) as f32;
                    let opacity = if theme.dark {
                        0.10 * (1.0 - t).powi(5)
                    } else {
                        0.05 * (1.0 - t)
                    };
                    pixel(theme.background.mix(theme.accent, opacity))
                })
                .collect();
            self.offsets = (0..h).map(|y| y * w / h).collect();
        }
    }

    pub(super) fn finish(&mut self) {
        self.layers.retain(|layer| layer.used);
        for layer in &mut self.layers {
            layer.used = false;
        }
    }

    pub(super) fn restore(&self, surface: &mut Surface, area: Px) {
        if area.is_empty() {
            return;
        }
        let l = area.left as usize;
        let r = area.right as usize;
        for y in area.top..area.bottom {
            let row = &mut surface.row(y)[l..r];
            if self.theme().high_contrast {
                row.fill(pixel(self.theme().background));
            } else {
                let start = self.offsets[y as usize];
                row.copy_from_slice(&self.ramp[start + l..start + r]);
            }
        }
    }

    fn quad(&mut self, r: i32) -> usize {
        if let Some(i) = self.quads.iter().position(|q| q.0 == r) {
            return i;
        }
        if self.quads.len() > 24 {
            self.quads.clear();
        }
        let table = (0..r * r)
            .map(|i| coverage(i % r, i / r, r) as u8)
            .collect();
        self.quads.push((r, table));
        self.quads.len() - 1
    }

    fn rim(&mut self, w: i32, h: i32, r: i32) -> usize {
        let dark = self.theme().dark;
        if let Some(i) = self.rims.iter().position(|s| (s.w, s.h, s.r) == (w, h, r)) {
            return i;
        }
        if self.rims.len() > 24 {
            self.rims.clear();
        }
        self.rims.push(Rim::new(w, h, r, dark));
        self.rims.len() - 1
    }

    #[expect(clippy::too_many_arguments)]
    pub(super) fn shadow(
        &mut self,
        canvas: &mut Canvas<'_>,
        rect: Px,
        clip: Px,
        radius: i32,
        spread: i32,
        offset: i32,
        strength: f32,
    ) {
        let peak = (strength * 255.0).round() as u8;
        let spread = spread.max(1);
        let idx = self
            .shadows
            .iter()
            .position(|s| (s.radius, s.spread, s.peak) == (radius, spread, peak))
            .unwrap_or_else(|| {
                if self.shadows.len() > 24 {
                    self.shadows.clear();
                }
                self.shadows.push(Shadow::new(radius, spread, peak));
                self.shadows.len() - 1
            });
        self.shadows[idx].paint(canvas, rect, clip, offset);
    }

    /// Draws a material over the full `rect`. Every loop is limited to `clip`,
    /// so a clip edge never rounds a corner of the shape.
    pub(super) fn draw(
        &mut self,
        surface: &mut Surface,
        rect: Px,
        clip: Px,
        radius: i32,
        dpi: Dpi,
    ) {
        let theme = self.theme();
        let clip = clip.intersect(surface.bounds());
        let radius = limit_radius(rect, radius);
        let vis = rect.intersect(clip);
        let shadow = shadow_style(theme, dpi);
        if vis.is_empty() {
            let reach = shadow.map_or(0, |(spread, offset, _)| spread + offset.abs());
            let around = Px {
                left: rect.left - reach,
                top: rect.top - reach,
                right: rect.right + reach,
                bottom: rect.bottom + reach,
            };
            if shadow.is_none() || around.intersect(clip).is_empty() {
                return;
            }
        }
        let glassy = theme.transparent && !theme.high_contrast;
        let layer = (glassy && !vis.is_empty())
            .then(|| self.capture(surface, rect, vis, clip, radius, dpi));
        let quad = self.quad(radius);
        let rim = (!theme.high_contrast)
            .then(|| self.rim(rect.right - rect.left, rect.bottom - rect.top, radius));
        if radius > 0 {
            // The capture above has seen the rows. Clear the corner blocks so
            // no sharp content survives in the rounded-off cutouts.
            let r = radius;
            let blocks = [
                (rect.left, rect.top, rect.left + r, rect.top + r),
                (rect.right - r, rect.top, rect.right, rect.top + r),
                (rect.left, rect.bottom - r, rect.left + r, rect.bottom),
                (rect.right - r, rect.bottom - r, rect.right, rect.bottom),
            ];
            for (left, top, right, bottom) in blocks {
                let block = Px {
                    left,
                    top,
                    right,
                    bottom,
                }
                .intersect(clip);
                self.restore(surface, block);
            }
        }
        let mut canvas = surface.as_canvas();
        if let Some((spread, offset, strength)) = shadow {
            self.shadow(&mut canvas, rect, clip, radius, spread, offset, strength);
        }
        if vis.is_empty() {
            return;
        }
        if let Some(idx) = layer {
            let Self {
                layers,
                quads,
                scratch,
                ..
            } = self;
            layers[idx].composite(&mut canvas, &mut scratch.row, rect, radius, &quads[quad].1);
        } else {
            fill_solid(
                &mut canvas,
                rect,
                clip,
                radius,
                pixel(theme.surface),
                &self.quads[quad].1,
            );
        }
        if let Some(rim) = rim {
            self.rims[rim].paint(&mut canvas, rect, clip);
        } else {
            rounded(&mut canvas, rect, clip, radius, pixel(theme.border), 255, 1);
        }
    }

    fn capture(
        &mut self,
        surface: &mut Surface,
        rect: Px,
        vis: Px,
        clip: Px,
        radius: i32,
        dpi: Dpi,
    ) -> usize {
        let theme = self.theme();
        let rq = dpi.pixels(1.75).max(1) as usize;
        let margin = 6 * rq as i32;
        let area = Px {
            left: rect.left - margin,
            top: rect.top - margin,
            right: rect.right + margin,
            bottom: rect.bottom + margin,
        }
        .intersect(clip);
        let key = Key {
            rect,
            vis,
            area,
            radius,
        };
        let idx = self
            .layers
            .iter()
            .position(|l| !l.used && l.key == Some(key))
            .or_else(|| self.layers.iter().position(|l| !l.used))
            .unwrap_or_else(|| {
                self.layers.push(Layer::default());
                self.layers.len() - 1
            });
        let scratch = &mut self.scratch;
        let (gw, gh) = downsample(surface, area, &mut scratch.capture);
        let layer = &mut self.layers[idx];
        layer.used = true;
        if layer.key == Some(key) && layer.source == scratch.capture {
            return idx;
        }
        layer.key = Some(key);
        std::mem::swap(&mut layer.source, &mut scratch.capture);
        layer.build(scratch, theme, (gw, gh), rq);
        idx
    }
}

// Spread, vertical offset (physical pixels) and peak alpha of the drop shadow.
fn shadow_style(theme: Theme, dpi: Dpi) -> Option<(i32, i32, f32)> {
    if theme.high_contrast {
        return None;
    }
    Some((
        dpi.pixels(8.0),
        dpi.pixels(2.5),
        if theme.dark { 0.30 } else { 0.14 },
    ))
}

pub(super) fn limit_radius(rect: Px, r: i32) -> i32 {
    r.min((rect.right - rect.left) / 2)
        .min((rect.bottom - rect.top) / 2)
        .max(0)
}

// At a pixel centre the signed distance to the nearest corner circle is
// the coverage ramp across a one-pixel footprint. Straight spans stay cheap.
pub(super) fn coverage(dx: i32, dy: i32, r: i32) -> u32 {
    if dx >= r || dy >= r {
        return 255;
    }
    let x = (r - dx) as f32 - 0.5;
    let y = (r - dy) as f32 - 0.5;
    ((r as f32 + 0.5 - (x * x + y * y).sqrt()).clamp(0.0, 1.0) * 255.0 + 0.5) as u32
}

pub(super) fn rounded(
    canvas: &mut Canvas<'_>,
    rect: Px,
    clip: Px,
    r: i32,
    color: u32,
    alpha: u32,
    stroke: i32,
) {
    let a = rect.intersect(clip);
    if a.is_empty() || alpha == 0 {
        return;
    }
    let r = limit_radius(rect, r);
    for y in a.top..a.bottom {
        let dy = (y - rect.top).min(rect.bottom - 1 - y);
        let edge = if dy < r { r.max(stroke) } else { stroke };
        let l = (rect.left + edge).clamp(a.left, a.right);
        let h = (rect.right - edge).clamp(l, a.right);
        if stroke == 0 || dy < stroke {
            canvas.blend_span(y, l, h, color, alpha);
        }
        let row = canvas.row(y);
        for x in (a.left..l).chain(h..a.right) {
            let dx = (x - rect.left).min(rect.right - 1 - x);
            let mut cov = coverage(dx, dy, r);
            if stroke > 0 && dx >= stroke && dy >= stroke {
                cov = cov.saturating_sub(coverage(dx - stroke, dy - stroke, r - stroke));
            }
            let dst = &mut row[x as usize];
            *dst = blend(*dst, color, (cov * alpha + 127) / 255);
        }
    }
}

// Opaque rounded fill using the cached corner coverage of `r` (r * r bytes).
fn fill_solid(canvas: &mut Canvas<'_>, rect: Px, clip: Px, r: i32, color: u32, quad: &[u8]) {
    let vis = rect.intersect(clip);
    for y in vis.top..vis.bottom {
        let dy = (y - rect.top).min(rect.bottom - 1 - y);
        if dy >= r {
            canvas.blend_span(y, vis.left, vis.right, color, 255);
            continue;
        }
        let row = canvas.row(y);
        let left = vis.left.max(rect.left)..vis.right.min(rect.left + r);
        for x in left {
            let cover = quad[(dy * r + x - rect.left) as usize];
            row[x as usize] = blend(row[x as usize], color, u32::from(cover));
        }
        let right = vis.left.max(rect.right - r)..vis.right.min(rect.right);
        for x in right {
            let cover = quad[(dy * r + rect.right - 1 - x) as usize];
            row[x as usize] = blend(row[x as usize], color, u32::from(cover));
        }
        canvas.blend_span(
            y,
            vis.left.max(rect.left + r),
            vis.right.min(rect.right - r),
            color,
            255,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Color;

    fn theme(dark: bool, transparent: bool) -> Theme {
        let mut theme = Theme::new(dark, Color::rgb(0x0067c0));
        theme.transparent = transparent;
        theme
    }

    fn surface(pixels: &mut [u32], width: i32, height: i32) -> Surface {
        Surface {
            bits: pixels.as_mut_ptr(),
            stride: width as usize,
            width,
            height,
            bottom_up: false,
        }
    }

    #[test]
    fn corner_coverage_is_symmetric() {
        assert_eq!(coverage(0, 0, 6), 0);
        assert_eq!(coverage(0, 6, 6), 255);
        assert!((1..255).contains(&coverage(1, 1, 6)));
        assert_eq!(coverage(2, 1, 6), coverage(1, 2, 6));
    }

    #[test]
    fn corner_cutouts_lose_the_content_beneath() {
        let (w, h) = (200, 100);
        let rect = Px {
            left: 20,
            top: 10,
            right: 180,
            bottom: 70,
        };
        let corners = [
            (rect.left, rect.top),
            (rect.right - 1, rect.top),
            (rect.left, rect.bottom - 1),
            (rect.right - 1, rect.bottom - 1),
        ];
        let mut pixels = vec![0x336699; (w * h) as usize];
        let mut surface = surface(&mut pixels, w, h);
        let mut material = Material::default();
        material.begin(w as u32, h as u32, theme(false, true));
        let bounds = surface.bounds();
        material.draw(&mut surface, rect, bounds, 20, Dpi::new(96));
        material.finish();
        for (x, y) in corners {
            // A shadow may darken the pixel; content left in place stays
            // dark red-wise, the near-white ambient does not.
            let red = pixels[(y * w + x) as usize] >> 16 & 0xff;
            assert!(red > 0x33, "corner ({x}, {y})");
        }
    }

    #[test]
    fn clipped_glass_keeps_a_straight_edge_at_the_clip() {
        let (w, h) = (200, 100);
        let mut pixels = vec![0x336699; (w * h) as usize];
        let mut surface = surface(&mut pixels, w, h);
        let mut material = Material::default();
        material.begin(w as u32, h as u32, theme(false, true));
        let rect = Px {
            left: 20,
            top: 10,
            right: 180,
            bottom: 70,
        };
        let clip = Px {
            left: 0,
            top: 0,
            right: w,
            bottom: 40,
        };
        material.draw(&mut surface, rect, clip, 20, Dpi::new(96));
        material.finish();
        // Row 39 is above the lower corner arcs: the glass reaches its left edge.
        assert_ne!(pixels[(39 * w + 21) as usize], 0x336699);
        assert_ne!(pixels[(39 * w + 178) as usize], 0x336699);
        // Nothing is written below the clip.
        assert!(
            pixels[(40 * w) as usize..(41 * w) as usize]
                .iter()
                .all(|&p| p == 0x336699)
        );
    }

    #[test]
    fn glass_is_solid_without_transparency() {
        let (w, h) = (120, 60);
        let mut pixels = vec![0x336699; (w * h) as usize];
        let mut surface = surface(&mut pixels, w, h);
        let mut material = Material::default();
        let theme = theme(false, false);
        material.begin(w as u32, h as u32, theme);
        let rect = Px {
            left: 10,
            top: 10,
            right: 110,
            bottom: 50,
        };
        let bounds = surface.bounds();
        material.draw(&mut surface, rect, bounds, 12, Dpi::new(96));
        assert_eq!(pixels[(30 * w + 60) as usize], pixel(theme.surface));
    }
}
