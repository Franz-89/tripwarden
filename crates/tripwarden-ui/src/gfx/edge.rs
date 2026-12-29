// From RustTaskManager, by the same author and under the same licence.
//! The rim and the drop shadow of a glass shape.
use super::{
    glass::coverage,
    surface::{Canvas, Px},
};

// The rim is two 1 px rings along the perimeter, an outer hairline and an inner
// specular line. Both fold into one (keep, add) pair per pixel, computed once.
struct RimPx {
    x: u16,
    keep: u16,
    add: u32,
}

pub(super) struct Rim {
    pub(super) w: i32,
    pub(super) h: i32,
    pub(super) r: i32,
    /// Row offset and end index into `pixels`, for each row that has any.
    rows: Vec<(u16, u32)>,
    pixels: Vec<RimPx>,
}

impl Rim {
    pub(super) fn new(w: i32, h: i32, r: i32, dark: bool) -> Self {
        let mut pixels = Vec::new();
        let mut rows = Vec::new();
        let (fw, fh) = (w as f32, h as f32);
        for y in 0..h {
            let dy = y.min(h - 1 - y);
            let e = if dy < 2 {
                w
            } else if dy < r {
                r
            } else {
                2
            }
            .min(w);
            let before = pixels.len();
            for x in (0..e).chain((w - e).max(e)..w) {
                let dx = x.min(w - 1 - x);
                let inside = |d: i32| {
                    if dx < d || dy < d {
                        0
                    } else {
                        coverage(dx - d, dy - d, r - d)
                    }
                };
                let (outer, one, two) = (coverage(dx, dy, r), inside(1), inside(2));
                let ring = outer.saturating_sub(one) as f32 / 255.0;
                let spec = one.saturating_sub(two) as f32 / 255.0;
                if ring == 0.0 && spec == 0.0 {
                    continue;
                }
                let t = 0.5 * x as f32 / fw + 0.5 * y as f32 / fh;
                let (tone, a1) = if dark {
                    ([255.0; 3], 0.22 - 0.17 * t)
                } else {
                    ([12.0, 26.0, 51.0], 0.10 + 0.10 * t)
                };
                let base = if dark { 0.14 } else { 0.95 };
                let a1 = a1 * ring;
                let a2 = base * (1.0 - 0.8 * x as f32 / fw) * (1.0 - y as f32 / fh) * spec;
                let keep = (((1.0 - a1) * (1.0 - a2)) * 256.0).round() as u16;
                // Headroom keeps the sum below 255 even for a white destination.
                let room = 255 - ((255 * u32::from(keep) + 128) >> 8);
                let [r, g, b] =
                    tone.map(|c| ((c * a1 * (1.0 - a2) + 255.0 * a2).round() as u32).min(room));
                let add = r << 16 | g << 8 | b;
                if keep < 256 || add != 0 {
                    pixels.push(RimPx {
                        x: x as u16,
                        keep,
                        add,
                    });
                }
            }
            if pixels.len() > before {
                rows.push((y as u16, pixels.len() as u32));
            }
        }
        pixels.shrink_to_fit();
        rows.shrink_to_fit();
        Self {
            w,
            h,
            r,
            rows,
            pixels,
        }
    }

    pub(super) fn paint(&self, canvas: &mut Canvas<'_>, rect: Px, clip: Px) {
        let clip = clip.intersect(canvas.bounds());
        let inside = rect.intersect(clip) == rect;
        let mut start = 0;
        for &(dy, end) in &self.rows {
            let (run, y) = (&self.pixels[start..end as usize], rect.top + i32::from(dy));
            start = end as usize;
            if y < clip.top || y >= clip.bottom {
                continue;
            }
            let row = canvas.row(y);
            for p in run {
                let x = rect.left + i32::from(p.x);
                if !inside && (x < clip.left || x >= clip.right) {
                    continue;
                }
                let dst = &mut row[x as usize];
                let keep = u32::from(p.keep);
                let rb = (((*dst & 0xff00ff) * keep + 0x80_0080) >> 8) & 0xff00ff;
                let g = (((*dst & 0xff00) * keep + 0x8000) >> 8) & 0xff00;
                *dst = (rb + (p.add & 0xff00ff)) | (g + (p.add & 0xff00));
            }
        }
    }
}

// Blends black over `row` with alpha `a` (0..=255), two packed multiplies per pixel.
fn darken(row: &mut [u32], a: u32) {
    let keep = 256 - a;
    for p in row {
        let rb = (((*p & 0xff00ff) * keep + 0x80_0080) >> 8) & 0xff00ff;
        let g = (((*p & 0xff00) * keep + 0x8000) >> 8) & 0xff00;
        *p = rb | g;
    }
}

// One mirrored quadrant of a nine-slice alpha bitmap, measured from the centre
// of a corner circle. Straight edges reuse the first column.
pub(super) struct Shadow {
    pub(super) radius: i32,
    pub(super) spread: i32,
    pub(super) peak: u8,
    size: i32,
    mask: Vec<u8>,
}
impl Shadow {
    pub(super) fn new(radius: i32, spread: i32, peak: u8) -> Self {
        let size = radius + spread + 1;
        let mut mask = Vec::with_capacity((size * size) as usize);
        for y in 0..size {
            for x in 0..size {
                let d = ((x * x + y * y) as f32).sqrt() - radius as f32;
                let a = (0.5 - 0.5 * d / spread as f32).clamp(0.0, 1.0);
                mask.push((f32::from(peak) * a * a * (3.0 - 2.0 * a)).round() as u8);
            }
        }
        Self {
            radius,
            spread,
            peak,
            size,
            mask,
        }
    }

    // Paints only outside the opaque core of the shape: nothing is written
    // between the straight edges for rows that the shape itself covers.
    pub(super) fn paint(&self, canvas: &mut Canvas<'_>, rect: Px, clip: Px, offset: i32) {
        let clip = clip.intersect(canvas.bounds());
        let reach = self.size - 1;
        let (cx0, cx1) = (rect.left + self.radius, rect.right - 1 - self.radius);
        let cy0 = rect.top + offset + self.radius;
        let cy1 = rect.bottom - 1 + offset - self.radius;
        for y in (cy0 - reach).max(clip.top)..=(cy1 + reach).min(clip.bottom - 1) {
            let dy = (cy0 - y).max(y - cy1).max(0);
            let mask = &self.mask[(dy * self.size) as usize..][..self.size as usize];
            let shape_dy = (y - rect.top).min(rect.bottom - 1 - y);
            let in_rows = shape_dy >= 0;
            let covered = in_rows && shape_dy >= self.radius;
            let row = canvas.row(y);
            if !in_rows && mask[0] > 1 {
                let span = cx0.max(clip.left)..(cx1 + 1).min(clip.right);
                if span.start < span.end {
                    darken(
                        &mut row[span.start as usize..span.end as usize],
                        u32::from(mask[0]),
                    );
                }
            }
            let left_end = if covered { rect.left } else { cx0 };
            let right_start = if covered { rect.right } else { cx1 + 1 };
            for x in (cx0 - reach).max(clip.left)..left_end.min(clip.right) {
                let a = mask[(cx0 - x) as usize];
                if a != 0 {
                    darken(&mut row[x as usize..=x as usize], u32::from(a));
                }
            }
            for x in right_start.max(clip.left)..(cx1 + reach + 1).min(clip.right) {
                let a = mask[(x - cx1) as usize];
                if a != 0 {
                    darken(&mut row[x as usize..=x as usize], u32::from(a));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfx::surface::Surface;

    #[test]
    fn shadow_mask_stays_inside_its_bounds() {
        let shadow = Shadow::new(20, 12, 77);
        assert_eq!(shadow.mask.len(), (shadow.size * shadow.size) as usize);
        assert!(shadow.mask.iter().all(|&a| a <= 77));
        assert_eq!(shadow.mask[0], 77);
        assert_eq!(*shadow.mask.last().unwrap(), 0);
        // Painting near and across the canvas edges neither panics nor leaves the clip.
        let (w, h) = (90, 70);
        for (left, top) in [(-30, -20), (10, 10), (60, 40), (80, 60)] {
            let mut pixels = vec![0xffffff; (w * h) as usize];
            let mut surface = Surface {
                bits: pixels.as_mut_ptr(),
                stride: w as usize,
                width: w,
                height: h,
                bottom_up: false,
            };
            let rect = Px {
                left,
                top,
                right: left + 70,
                bottom: top + 50,
            };
            let clip = Px {
                left: 5,
                top: 5,
                right: 85,
                bottom: 65,
            };
            shadow.paint(&mut surface.as_canvas(), rect, clip, 4);
            for (i, &p) in pixels.iter().enumerate() {
                let (x, y) = (i as i32 % w, i as i32 / w);
                let inside = x >= clip.left && x < clip.right && y >= clip.top && y < clip.bottom;
                assert!(inside || p == 0xffffff);
            }
        }
    }
}
