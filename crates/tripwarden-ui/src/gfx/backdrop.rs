// From RustTaskManager, by the same author and under the same licence.
//! What shows through the glass: the pixels beneath, averaged, blurred and tinted.
use super::surface::{Canvas, Px, Surface, blend, pixel};
use crate::theme::{Color, Theme};

#[derive(Default)]
pub(super) struct Scratch {
    pub(super) capture: Vec<u32>,
    wide: Vec<u64>,
    swap: Vec<u64>,
    texels: Vec<u32>,
    pub(super) row: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Key {
    pub(super) rect: Px,
    pub(super) vis: Px,
    pub(super) area: Px,
    pub(super) radius: i32,
}

#[derive(Default)]
pub(super) struct Layer {
    pub(super) key: Option<Key>,
    pub(super) used: bool,
    /// Quarter-resolution average of the captured pixels, compared every frame.
    pub(super) source: Vec<u32>,
    /// Blurred, tinted texels, vertically expanded to one row per visible pixel row.
    rows: Vec<u32>,
    /// Texels per row in `rows` (one more than the number of 4 px groups).
    texels: usize,
}

/// Alpha of the tint over the blurred backdrop. It is raised until both text colors
/// keep 4.5:1 against the worst (darkest in light, lightest in dark) backdrop texel.
fn tint_alpha(theme: Theme, worst: Color) -> f32 {
    let mut alpha: f32 = if theme.dark { 0.50 } else { 0.56 };
    while alpha < 1.0 {
        let bg = worst.mix(theme.surface, alpha);
        if theme.secondary.contrast(bg) >= 4.5 && theme.text.contrast(bg) >= 4.5 {
            break;
        }
        alpha = (alpha + 0.05).min(1.0);
    }
    alpha
}

// Averages 4x4 tiles of `a`. The ragged last column and row replicate the edge
// instead of reading outside the area.
pub(super) fn downsample(surface: &mut Surface, a: Px, out: &mut Vec<u32>) -> (usize, usize) {
    const RB: u32 = 0xff00ff;
    const G: u32 = 0xff00;
    let (aw, ah) = ((a.right - a.left) as usize, (a.bottom - a.top) as usize);
    let (w, h) = (aw.div_ceil(4), ah.div_ceil(4));
    out.clear();
    out.resize(w * h, 0);
    let canvas = surface.as_canvas();
    let line = |y: i32| {
        let index = if canvas.bottom_up {
            canvas.height - 1 - y
        } else {
            y
        } as usize;
        let start = index * canvas.stride + a.left as usize;
        &canvas.pixels[start..start + aw]
    };
    let pack = |rb: u32, g: u32| (((rb + 0x80008) >> 4) & RB) | (((g + 0x800) >> 4) & G);
    for (j, dst) in out.chunks_exact_mut(w).enumerate() {
        let y = a.top + 4 * j as i32;
        let last = a.bottom - 1;
        let rows = [
            line(y),
            line((y + 1).min(last)),
            line((y + 2).min(last)),
            line((y + 3).min(last)),
        ];
        let full = aw / 4;
        let tiles = rows[0]
            .as_chunks::<4>()
            .0
            .iter()
            .zip(rows[1].as_chunks::<4>().0)
            .zip(rows[2].as_chunks::<4>().0)
            .zip(rows[3].as_chunks::<4>().0);
        for (d, (((r0, r1), r2), r3)) in dst.iter_mut().zip(tiles) {
            let mut rb = 0;
            let mut g = 0;
            for p in [
                r0[0], r0[1], r0[2], r0[3], r1[0], r1[1], r1[2], r1[3], r2[0], r2[1], r2[2], r2[3],
                r3[0], r3[1], r3[2], r3[3],
            ] {
                rb += p & RB;
                g += p & G;
            }
            *d = pack(rb, g);
        }
        if full < w {
            let (mut rb, mut g) = (0, 0);
            for row in rows {
                for k in 0..4 {
                    let p = row[(full * 4 + k).min(aw - 1)];
                    rb += p & RB;
                    g += p & G;
                }
            }
            dst[full] = pack(rb, g);
        }
    }
    (w, h)
}

// Three 21-bit lanes (r, g, b) in a u64: a running box sum of up to 21 taps
// never carries between lanes, and a fixed-point reciprocal divides all at once.
const LANES: u64 = 1 | 1 << 21 | 1 << 42;
const LANE_MASK: u64 = LANES * 0xff;

fn widen(p: u32) -> u64 {
    u64::from((p >> 16) & 0xff) | u64::from((p >> 8) & 0xff) << 21 | u64::from(p & 0xff) << 42
}

fn narrow(v: u64) -> u32 {
    ((v & 0xff) as u32) << 16 | (((v >> 21) & 0xff) as u32) << 8 | ((v >> 42) & 0xff) as u32
}

// One box pass over the rows of `src` (h rows of w), written transposed into
// `dst` (w rows of h). Two passes restore the orientation. Edges replicate.
fn box_pass(src: &[u64], dst: &mut [u64], w: usize, h: usize, r: usize) {
    let n = 2 * r + 1;
    let reciprocal = (4096 + n as u64 / 2) / n as u64;
    for (y, row) in src.chunks_exact(w).enumerate() {
        let mut sum = 0_u64;
        for i in 0..=2 * r {
            sum += row[i.saturating_sub(r).min(w - 1)];
        }
        for x in 0..w {
            dst[x * h + y] = ((sum * reciprocal + (LANES << 11)) >> 12) & LANE_MASK;
            sum = sum + row[(x + r + 1).min(w - 1)] - row[x.saturating_sub(r)];
        }
    }
}

impl Layer {
    // Blur, boost saturation, bake the tint and expand vertically.
    pub(super) fn build(
        &mut self,
        s: &mut Scratch,
        theme: Theme,
        (gw, gh): (usize, usize),
        rq: usize,
    ) {
        let Some(Key {
            rect, vis, area, ..
        }) = self.key
        else {
            return;
        };
        {
            s.wide.clear();
            s.wide.extend(self.source.iter().map(|&p| widen(p)));
            s.swap.clear();
            s.swap.resize(gw * gh, 0);
            for _ in 0..3 {
                box_pass(&s.wide, &mut s.swap, gw, gh, rq);
                box_pass(&s.swap, &mut s.wide, gh, gw, rq);
            }
        }
        // Texel columns are padded by one texel per side, rows are clamped.
        let first = (vis.left - area.left + 2) / 4;
        let last = (vis.right - 1 - area.left + 2) / 4;
        let (ia, tw) = (first - 1, (last - first + 2) as usize);
        let top = ((vis.top - area.top + 2) / 4 - 1).clamp(0, gh as i32 - 1) as usize;
        let bottom = ((vis.bottom - 1 - area.top + 2) / 4).clamp(0, gh as i32 - 1) as usize;
        let th = bottom - top + 1;
        s.texels.clear();
        let mut worst = (if theme.dark { 0 } else { u32::MAX }, 0);
        for j in top..=bottom {
            let row = &s.wide[j * gw..(j + 1) * gw];
            for t in 0..tw as i32 {
                let (r, g, b) = {
                    let p = narrow(row[(ia + t).clamp(0, gw as i32 - 1) as usize]);
                    (p >> 16 & 0xff, p >> 8 & 0xff, p & 0xff)
                };
                let gray = ((r + 2 * g + b) / 4) as i32;
                let [r, g, b] =
                    [r, g, b].map(|v| (v as i32 + (v as i32 - gray)).clamp(0, 255) as u32);
                let luma = r + 2 * g + b;
                let p = r << 16 | g << 8 | b;
                if (theme.dark && luma >= worst.0) || (!theme.dark && luma <= worst.0) {
                    worst = (luma, p);
                }
                s.texels.push(p);
            }
        }
        let alpha = (255.0 * tint_alpha(theme, Color::rgb(worst.1))).ceil() as u32;
        let sheen = if theme.dark { 6.0 } else { 10.0 };
        let height = (rect.bottom - rect.top).max(1) as f32;
        for (jj, row) in s.texels.chunks_exact_mut(tw).enumerate() {
            let centre = (area.top + 4 * (top + jj) as i32 + 2 - rect.top) as f32;
            let white = (sheen * (1.0 - (centre / height).clamp(0.0, 1.0))).round() as u32;
            for p in row {
                *p = blend(*p, pixel(theme.surface), alpha);
                if white > 0 {
                    *p = blend(*p, 0xffffff, white);
                }
            }
        }
        let rows = (vis.bottom - vis.top) as usize;
        self.texels = tw;
        self.rows.clear();
        self.rows.resize(rows * tw, 0);
        for (ry, dst) in self.rows.chunks_exact_mut(tw).enumerate() {
            let p = vis.top - area.top + ry as i32 + 2;
            let (above, below) = (
                (p / 4 - 1).clamp(0, gh as i32 - 1),
                (p / 4).clamp(0, gh as i32 - 1),
            );
            let (a, b) = (above as usize - top, below as usize - top);
            debug_assert!(a < th && b < th);
            let weight = (1 + 2 * (p % 4)) as u32;
            let (ra, rb) = (
                &s.texels[a * tw..(a + 1) * tw],
                &s.texels[b * tw..(b + 1) * tw],
            );
            for ((d, &x), &y) in dst.iter_mut().zip(ra).zip(rb) {
                *d = lerp(x, y, weight);
            }
        }
    }

    // Expands each texel row 4x horizontally and writes it into the shape,
    // blending the corner pixels with what was already there.
    pub(super) fn composite(
        &self,
        canvas: &mut Canvas<'_>,
        buf: &mut Vec<u32>,
        rect: Px,
        r: i32,
        quad: &[u8],
    ) {
        let Some(Key { vis, area, .. }) = self.key else {
            return;
        };
        let tw = self.texels;
        buf.clear();
        buf.resize(4 * (tw - 1), 0);
        let skip = ((vis.left - area.left + 2) % 4) as usize;
        let width = (vis.right - vis.left) as usize;
        for (ry, texels) in self.rows.chunks_exact(tw).enumerate() {
            expand(texels, buf);
            let span = &buf[skip..skip + width];
            let y = vis.top + ry as i32;
            let dy = (y - rect.top).min(rect.bottom - 1 - y);
            let row = &mut canvas.row(y)[vis.left as usize..vis.right as usize];
            if dy >= r {
                row.copy_from_slice(span);
                continue;
            }
            let left_end = (rect.left + r).clamp(vis.left, vis.right);
            let right_start = (rect.right - r).clamp(left_end, vis.right);
            for x in vis.left..left_end {
                let i = (x - vis.left) as usize;
                let cover = quad[(dy * r + x - rect.left) as usize];
                row[i] = blend(row[i], span[i], u32::from(cover));
            }
            let (a, b) = (
                (left_end - vis.left) as usize,
                (right_start - vis.left) as usize,
            );
            row[a..b].copy_from_slice(&span[a..b]);
            for x in right_start..vis.right {
                let i = (x - vis.left) as usize;
                let cover = quad[(dy * r + rect.right - 1 - x) as usize];
                row[i] = blend(row[i], span[i], u32::from(cover));
            }
        }
    }
}

// Fixed point, 1/8-pixel interpolation of packed RGB.
fn lerp(a: u32, b: u32, t: u32) -> u32 {
    let rb = (a & 0xff00ff) * (8 - t) + (b & 0xff00ff) * t + 0x40004;
    let g = (a & 0xff00) * (8 - t) + (b & 0xff00) * t + 0x400;
    ((rb >> 3) & 0xff00ff) | ((g >> 3) & 0xff00)
}

// Each pair of neighbouring texels yields 4 pixels with weights 7/1, 5/3, 3/5
// and 1/7 (in eighths), by incremental packed additions. The wrapping step is
// exact because every true lane value is non-negative and below 2^16.
fn expand(texels: &[u32], out: &mut [u32]) {
    for (pair, dst) in texels.windows(2).zip(out.as_chunks_mut::<4>().0) {
        let (a, b) = (pair[0], pair[1]);
        let (a_rb, b_rb, a_g, b_g) = (a & 0xff00ff, b & 0xff00ff, a & 0xff00, b & 0xff00);
        let mut rb = a_rb * 7 + b_rb + 0x40004;
        let mut g = a_g * 7 + b_g + 0x400;
        let step_rb = b_rb.wrapping_sub(a_rb).wrapping_mul(2);
        let step_g = b_g.wrapping_sub(a_g).wrapping_mul(2);
        for px in dst {
            *px = ((rb >> 3) & 0xff00ff) | ((g >> 3) & 0xff00);
            rb = rb.wrapping_add(step_rb);
            g = g.wrapping_add(step_g);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contrast_on_opposite_backdrops() {
        for dark in [false, true] {
            let theme = Theme::new(dark, Color::rgb(0x0067c0));
            for value in (0..=255).step_by(5) {
                let worst = Color::rgb(value * 0x010101);
                let bg = worst.mix(theme.surface, tint_alpha(theme, worst));
                assert!(theme.secondary.contrast(bg) >= 4.5 && theme.text.contrast(bg) >= 4.5);
            }
        }
    }

    #[test]
    fn blur_preserves_constant_edges_and_single_pixel_strips() {
        for (w, h) in [(1, 1), (3, 1), (7, 9)] {
            let input = vec![widen(0xb19d20); w * h];
            let mut out = vec![0; w * h];
            box_pass(&input, &mut out, w, h, 4);
            assert_eq!(input, out);
        }
    }

    #[test]
    fn blur_of_a_step_stays_monotonic_without_overshoot() {
        let w = 40;
        let mut input: Vec<u64> = (0..w)
            .map(|x| widen(if x < 20 { 0x102030 } else { 0xe0d0c0 }))
            .collect();
        let mut tmp = vec![0; w];
        for _ in 0..3 {
            box_pass(&input, &mut tmp, w, 1, 4);
            box_pass(&tmp, &mut input, 1, w, 4);
        }
        let reds: Vec<u32> = input.iter().map(|&v| narrow(v) >> 16).collect();
        assert!(reds.windows(2).all(|p| p[0] <= p[1]));
        assert_eq!((reds[0], reds[w - 1]), (0x10, 0xe0));
    }

    #[test]
    fn constant_source_composites_to_a_constant() {
        for tw in [2, 3, 9] {
            let texels = vec![0x3a7bd5; tw];
            let mut out = vec![0; 4 * (tw - 1)];
            expand(&texels, &mut out);
            assert!(out.iter().all(|&p| p == 0x3a7bd5));
        }
        let (a, b) = (0x000000, 0xffffff);
        let mut out = [0; 4];
        expand(&[a, b], &mut out);
        assert_eq!(out, [0x202020, 0x606060, 0x9f9f9f, 0xdfdfdf]);
    }
}
