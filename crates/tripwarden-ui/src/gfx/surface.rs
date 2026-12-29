// From RustTaskManager, by the same author and under the same licence.
//! Pixel memory and the plain operations on it.
use crate::theme::Color;

/// Pixel rectangle with exclusive right and bottom edges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Px {
    pub(super) left: i32,
    pub(super) top: i32,
    pub(super) right: i32,
    pub(super) bottom: i32,
}

impl Px {
    pub(super) fn intersect(self, other: Self) -> Self {
        Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        }
    }

    pub(super) fn is_empty(self) -> bool {
        self.right <= self.left || self.bottom <= self.top
    }
}

/// The 32-bit top-down or bottom-up pixel memory behind the DirectWrite bitmap target.
pub(super) struct Surface {
    pub(super) bits: *mut u32,
    pub(super) stride: usize,
    pub(super) width: i32,
    pub(super) height: i32,
    pub(super) bottom_up: bool,
}

impl Surface {
    pub(super) fn bounds(&self) -> Px {
        Px {
            left: 0,
            top: 0,
            right: self.width,
            bottom: self.height,
        }
    }

    /// Appends the pixels of `area` (inside the surface) to `out`, row by row.
    pub(super) fn copy_out(&mut self, area: Px, out: &mut Vec<u32>) {
        for y in area.top..area.bottom {
            out.extend_from_slice(&self.row(y)[area.left as usize..area.right as usize]);
        }
    }

    /// Writes back pixels saved by [`Self::copy_out`]; returns how many were consumed.
    pub(super) fn copy_back(&mut self, area: Px, saved: &[u32]) -> usize {
        let width = (area.right - area.left) as usize;
        for (index, y) in (area.top..area.bottom).enumerate() {
            self.row(y)[area.left as usize..area.right as usize]
                .copy_from_slice(&saved[index * width..(index + 1) * width]);
        }
        width * (area.bottom - area.top) as usize
    }

    /// Returns the pixels of row `y`, which must lie inside the surface.
    pub(super) fn row(&mut self, y: i32) -> &mut [u32] {
        debug_assert!(y >= 0 && y < self.height);
        let index = if self.bottom_up {
            (self.height - 1 - y) as usize
        } else {
            y as usize
        };
        // SAFETY: `bits` points to `height` rows of `stride >= width` pixels owned by the GDI
        // bitmap behind the target, which outlives this surface and is re-read after resizing.
        unsafe {
            std::slice::from_raw_parts_mut(self.bits.add(index * self.stride), self.width as usize)
        }
    }
    /// Exposes the surface pixel memory as a pure [`Canvas`] for the duration of a call.
    pub(super) fn as_canvas(&mut self) -> Canvas<'_> {
        // SAFETY: `bits` points to `height` rows of `stride >= width` pixels owned by the GDI
        // bitmap behind the target, which outlives the returned borrow.
        let pixels = unsafe {
            std::slice::from_raw_parts_mut(self.bits, self.stride * self.height as usize)
        };
        Canvas {
            pixels,
            stride: self.stride,
            width: self.width,
            height: self.height,
            bottom_up: self.bottom_up,
        }
    }
}

/// Pure slice-backed pixel buffer, so the rasterizers can be unit-tested without a Win32 DIB.
pub(super) struct Canvas<'a> {
    pub(super) pixels: &'a mut [u32],
    pub(super) stride: usize,
    pub(super) width: i32,
    pub(super) height: i32,
    pub(super) bottom_up: bool,
}

impl Canvas<'_> {
    pub(super) fn bounds(&self) -> Px {
        Px {
            left: 0,
            top: 0,
            right: self.width,
            bottom: self.height,
        }
    }

    pub(super) fn row(&mut self, y: i32) -> &mut [u32] {
        debug_assert!(y >= 0 && y < self.height);
        let index = if self.bottom_up {
            (self.height - 1 - y) as usize
        } else {
            y as usize
        };
        let start = index * self.stride;
        &mut self.pixels[start..start + self.width as usize]
    }

    pub(super) fn blend_span(&mut self, y: i32, x0: i32, x1: i32, color: u32, alpha: u32) {
        if alpha == 0 || x0 >= x1 {
            return;
        }
        let row = &mut self.row(y)[x0 as usize..x1 as usize];
        if alpha >= 255 {
            row.fill(color);
        } else {
            let (sr, sg, sb) = unpack_rgb(color);
            for dst in row {
                *dst = fast_blend(*dst, sr, sg, sb, alpha);
            }
        }
    }
}

pub(super) fn pixel(color: Color) -> u32 {
    let [red, green, blue, _] = color.0.to_be_bytes();
    (u32::from(red) << 16) | (u32::from(green) << 8) | u32::from(blue)
}

#[inline]
fn unpack_rgb(color: u32) -> (u32, u32, u32) {
    ((color >> 16) & 0xff, (color >> 8) & 0xff, color & 0xff)
}

#[inline]
fn fast_blend(destination: u32, src_r: u32, src_g: u32, src_b: u32, alpha: u32) -> u32 {
    let inv = 255 - alpha;
    let dr = (destination >> 16) & 0xff;
    let dg = (destination >> 8) & 0xff;
    let db = destination & 0xff;
    let r = {
        let x = src_r * alpha + dr * inv + 128;
        (x + (x >> 8)) >> 8
    };
    let g = {
        let x = src_g * alpha + dg * inv + 128;
        (x + (x >> 8)) >> 8
    };
    let b = {
        let x = src_b * alpha + db * inv + 128;
        (x + (x >> 8)) >> 8
    };
    (r << 16) | (g << 8) | b
}

pub(super) fn blend(destination: u32, source: u32, alpha: u32) -> u32 {
    let (sr, sg, sb) = unpack_rgb(source);
    fast_blend(destination, sr, sg, sb, alpha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blends_channels_by_alpha() {
        assert_eq!(blend(0x0000_0000, 0x00ff_ffff, 255), 0x00ff_ffff);
        assert_eq!(blend(0x00ff_ffff, 0x0000_0000, 0), 0x00ff_ffff);
        assert_eq!(blend(0x0000_0000, 0x00ff_8000, 128), 0x0080_4000);
        // Verify fast_blend matches exact integer rounding across full alpha range.
        for alpha in 0..=255 {
            for &(dst, src) in &[
                (0x0012_3456, 0x00fe_dcba),
                (0x00ff_ffff, 0x0000_0000),
                (0x0000_0000, 0x00ff_ffff),
            ] {
                let exact = {
                    let ch = |shift: u32| {
                        let (d, s) = ((dst >> shift) & 0xff, (src >> shift) & 0xff);
                        (s * alpha + d * (255 - alpha) + 127) / 255
                    };
                    (ch(16) << 16) | (ch(8) << 8) | ch(0)
                };
                assert_eq!(blend(dst, src, alpha), exact, "alpha={alpha}");
            }
        }
    }

    #[test]
    fn converts_rgba_colors_to_pixels() {
        assert_eq!(pixel(Color::rgb(0x12_34_56)), 0x0012_3456);
    }

    #[test]
    fn intersects_pixel_rectangles() {
        let a = Px {
            left: 0,
            top: 0,
            right: 10,
            bottom: 10,
        };
        let b = Px {
            left: 5,
            top: 8,
            right: 20,
            bottom: 20,
        };
        let both = a.intersect(b);
        assert_eq!(
            both,
            Px {
                left: 5,
                top: 8,
                right: 10,
                bottom: 10
            }
        );
        assert!(!both.is_empty());
        assert!(
            a.intersect(Px {
                left: 12,
                top: 0,
                right: 20,
                bottom: 5
            })
            .is_empty()
        );
    }
}
