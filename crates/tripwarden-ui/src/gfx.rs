// From RustTaskManager, by the same author and under the same licence.
//! The software renderer: our own shapes in a DIB, text by DirectWrite. A frame ends in memory;
//! [`Graphics::present`] copies it to a window and [`Graphics::image`] to a picture. The screen is
//! never read.
use crate::{
    image::Image,
    metrics::{Dpi, Point, Rect},
    theme::{Color, Theme},
};
use std::mem::{ManuallyDrop, size_of};
use windows::{
    Win32::{
        Foundation::{COLORREF, E_FAIL},
        Graphics::{
            DirectWrite::*,
            Gdi::{
                BitBlt, DIBSECTION, GetCurrentObject, GetObjectW, HDC, OBJ_BITMAP, SRCCOPY,
                SetPixelV,
            },
        },
    },
    core::Result,
};

mod backdrop;
mod edge;
mod fonts;
mod glass;
mod shapes;
mod surface;
mod text;

use fonts::Fonts;
use surface::{Px, Surface, blend, pixel};
pub use text::TextStyle;
use text::{Recording, Text, ink_reach, outside_strips};

pub(crate) struct Graphics {
    target: IDWriteBitmapRenderTarget,
    dc: HDC,
    params: IDWriteRenderingParams,
    surface: Surface,
    clip: Px,
    size: (u32, u32),
    dpi: Dpi,
    text: Text,
    material: glass::Material,
    /// Scratch for the pixels `text` saves outside the clip; reused to avoid allocations.
    text_saved: Vec<u32>,
}

impl Graphics {
    /// `size` is in physical pixels.
    pub(crate) fn new(size: (u32, u32), dpi: Dpi) -> Result<Self> {
        Self::with(size, Text::new(dpi.scale(), Fonts::of_user()?)?, dpi)
    }

    /// With no font but those of Windows itself, or not at all.
    pub(crate) fn with_fonts_of_windows(size: (u32, u32), dpi: Dpi) -> Result<Self> {
        Self::with(size, Text::new(dpi.scale(), Fonts::of_windows()?)?, dpi)
    }

    fn with(size: (u32, u32), text: Text, dpi: Dpi) -> Result<Self> {
        // SAFETY: The factory is live. The bitmap target owns its memory DC and DIB section,
        // and the rendering parameters are system defaults.
        let (target, params) = unsafe {
            let interop = text.factory.GetGdiInterop()?;
            let target = interop.CreateBitmapRenderTarget(None, size.0.max(1), size.1.max(1))?;
            target.SetPixelsPerDip(dpi.scale())?;
            (target, text.factory.CreateRenderingParams()?)
        };
        // SAFETY: The target is live.
        let dc = unsafe { target.GetMemoryDC() };
        let surface = Self::read_surface(dc)?;
        let clip = surface.bounds();
        Ok(Self {
            target,
            dc,
            params,
            surface,
            clip,
            size,
            dpi,
            text,
            material: glass::Material::default(),
            text_saved: Vec::new(),
        })
    }

    fn read_surface(dc: HDC) -> Result<Surface> {
        let mut section = DIBSECTION::default();
        // SAFETY: The memory DC holds the target's DIB section; the buffer is writable and its
        // size is passed to GetObjectW.
        let copied = unsafe {
            GetObjectW(
                GetCurrentObject(dc, OBJ_BITMAP),
                size_of::<DIBSECTION>() as i32,
                Some((&mut section as *mut DIBSECTION).cast()),
            )
        };
        if copied == 0 || section.dsBm.bmBits.is_null() || section.dsBm.bmBitsPixel != 32 {
            return Err(E_FAIL.into());
        }
        let mut surface = Surface {
            bits: section.dsBm.bmBits.cast(),
            stride: section.dsBm.bmWidthBytes as usize / 4,
            width: section.dsBm.bmWidth,
            height: section.dsBm.bmHeight,
            bottom_up: false,
        };
        // The bitmap header is not a reliable orientation indicator for this DIB, so ask GDI
        // where its top-left pixel lands in memory.
        const PROBE: u32 = 0x0003_0201;
        // SAFETY: The DC is live and (0, 0) lies inside every bitmap of at least 1x1 pixel.
        let _ = unsafe { SetPixelV(dc, 0, 0, COLORREF(0x0001_0203)) };
        surface.bottom_up = surface.height > 1
            && surface.row(0)[0] != PROBE
            && surface.row(surface.height - 1)[0] == PROBE;
        Ok(surface)
    }

    pub(crate) fn resize(&mut self, size: (u32, u32), dpi: Dpi) -> Result<()> {
        if size == self.size && dpi == self.dpi {
            return Ok(());
        }
        self.material = glass::Material::default();
        self.size = size;
        if dpi != self.dpi {
            self.dpi = dpi;
            // SAFETY: The target is live.
            unsafe { self.target.SetPixelsPerDip(dpi.scale())? };
            self.text.pixels_per_dip = dpi.scale();
            self.text.rebuild_formats()?;
        }
        self.clip = self.surface.bounds();
        Ok(())
    }

    /// Whether the system has a symbol font for `TextStyle::Icon`.
    pub(crate) fn has_icon_font(&self) -> bool {
        self.text.fonts.icons.is_some()
    }

    /// Paints one whole frame in memory, on the ambient backdrop.
    pub(crate) fn frame(
        &mut self,
        theme: &Theme,
        paint: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let (width, height) = (self.size.0.max(1), self.size.1.max(1));
        if (width, height) != (self.surface.width as u32, self.surface.height as u32) {
            // SAFETY: No DIB slice survives Resize. Refresh the surface before drawing.
            unsafe { self.target.Resize(width, height)? };
            self.surface = Self::read_surface(self.dc)?;
        }
        self.material.begin(width, height, *theme);
        self.clip = self.surface.bounds();
        self.material.restore(&mut self.surface, self.clip);
        let result = paint(self);
        self.material.finish();
        self.text.evict();
        result
    }

    /// Copies the last frame to `dc`, the client area of a window.
    pub(crate) fn present(&self, dc: HDC) -> Result<()> {
        let (width, height) = (self.surface.width, self.surface.height);
        // SAFETY: Both DCs are live, and Windows clips the copy to the destination.
        unsafe { BitBlt(dc, 0, 0, width, height, Some(self.dc), 0, 0, SRCCOPY) }
    }

    /// A copy of the last frame.
    pub(crate) fn image(&mut self) -> Image {
        let bounds = self.surface.bounds();
        let mut pixels = Vec::new();
        self.surface.copy_out(bounds, &mut pixels);
        Image {
            width: self.surface.width.unsigned_abs(),
            height: self.surface.height.unsigned_abs(),
            rgb: pixels
                .into_iter()
                .flat_map(|pixel| {
                    let [_, red, green, blue] = pixel.to_be_bytes();
                    [red, green, blue]
                })
                .collect(),
        }
    }

    fn to_pixels(&self, rect: Rect) -> Px {
        Px {
            left: self.dpi.pixels(rect.left),
            top: self.dpi.pixels(rect.top),
            right: self.dpi.pixels(rect.right),
            bottom: self.dpi.pixels(rect.bottom),
        }
    }

    fn blend_rect(&mut self, area: Px, color: u32, alpha: u32) {
        let area = area.intersect(self.clip).intersect(self.surface.bounds());
        if area.is_empty() || alpha == 0 {
            return;
        }
        for y in area.top..area.bottom {
            let row = &mut self.surface.row(y)[area.left as usize..area.right as usize];
            if alpha >= 255 {
                row.fill(color);
            } else {
                for destination in row {
                    *destination = blend(*destination, color, alpha);
                }
            }
        }
    }

    fn blend_pixel(&mut self, x: i32, y: i32, color: u32, alpha: u32) {
        if x >= self.clip.left && x < self.clip.right && y >= self.clip.top && y < self.clip.bottom
        {
            let row = self.surface.row(y);
            row[x as usize] = blend(row[x as usize], color, alpha);
        }
    }

    pub(crate) fn fill(&mut self, rect: Rect, color: Color) {
        self.blend_rect(self.to_pixels(rect), pixel(color), 255);
    }

    /// The nearest whole number of pixels, in DIPs.
    pub(crate) fn snap(&self, dips: f32) -> f32 {
        self.dpi.dips(self.dpi.pixels(dips))
    }

    /// A line one physical pixel high along the top of `rect`.
    pub(crate) fn hairline(&mut self, rect: Rect, color: Color) {
        let area = self.to_pixels(rect);
        let line = Px {
            bottom: area.top + 1,
            ..area
        };
        self.blend_rect(line, pixel(color), 255);
    }

    pub(crate) fn line(
        &mut self,
        start: Point,
        end: Point,
        width: f32,
        color: Color,
    ) -> Result<()> {
        let scale = self.dpi.scale();
        let thickness = (width * scale).round().max(1.0) as i32;
        let rgb = pixel(color);
        let (x0, y0, x1, y1) = (
            start.x * scale,
            start.y * scale,
            end.x * scale,
            end.y * scale,
        );
        let (dx, dy) = (x1 - x0, y1 - y0);
        if dx.abs() < 0.01 || dy.abs() < 0.01 {
            let left = x0.min(x1).round() as i32;
            let top = y0.min(y1).round() as i32;
            let area = if dx.abs() < 0.01 {
                Px {
                    left: left - thickness / 2,
                    top,
                    right: left - thickness / 2 + thickness,
                    bottom: y0.max(y1).round() as i32,
                }
            } else {
                Px {
                    left,
                    top: top - thickness / 2,
                    right: x0.max(x1).round() as i32,
                    bottom: top - thickness / 2 + thickness,
                }
            };
            self.blend_rect(area, rgb, 255);
            return Ok(());
        }
        // Xiaolin Wu's antialiased line, repeated side by side for thicker strokes.
        let steep = dy.abs() > dx.abs();
        let (a0, b0, a1, b1) = if steep {
            (y0, x0, y1, x1)
        } else {
            (x0, y0, x1, y1)
        };
        let (a0, b0, a1, b1) = if a0 > a1 {
            (a1, b1, a0, b0)
        } else {
            (a0, b0, a1, b1)
        };
        let gradient = (b1 - b0) / (a1 - a0);
        for a in a0.round() as i32..=a1.round() as i32 {
            let b = b0 + gradient * (a as f32 - a0) - (thickness - 1) as f32 / 2.0;
            let base = b.floor();
            let fraction = ((b - base) * 255.0).round() as u32;
            for offset in 0..thickness {
                let row = base as i32 + offset;
                let (x, y) = if steep { (row, a) } else { (a, row) };
                let (x2, y2) = if steep { (row + 1, a) } else { (a, row + 1) };
                let covered = if offset == 0 { 255 - fraction } else { 255 };
                self.blend_pixel(x, y, rgb, covered);
                if offset == thickness - 1 {
                    self.blend_pixel(x2, y2, rgb, fraction);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn clip(
        &mut self,
        rect: Rect,
        paint: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let previous = self.clip;
        let area = previous.intersect(self.to_pixels(rect));
        if area.is_empty() {
            return Ok(());
        }
        self.clip = area;
        let result = paint(self);
        self.clip = previous;
        result
    }

    pub(crate) fn text(
        &mut self,
        text: &str,
        rect: Rect,
        style: TextStyle,
        color: Color,
    ) -> Result<()> {
        if text.is_empty() || rect.width() < 1.0 || rect.height() < 1.0 {
            return Ok(());
        }
        let area = self.clip.intersect(self.to_pixels(rect));
        if area.is_empty() {
            return Ok(());
        }
        // No clip stops DirectWrite from blending glyphs into the bitmap, so the pixels of
        // the strips of the text's real ink outside the clip are saved before drawing and put
        // back after. Text whose ink stays inside the clip pays nothing.
        let entry = self.text.layout(text, rect.width(), rect.height(), style)?;
        let reach = ink_reach(
            rect.left,
            rect.top,
            rect.width(),
            rect.height(),
            entry.overhang,
            self.dpi.scale(),
        )
        .intersect(self.surface.bounds());
        let strips = outside_strips(reach, self.clip);
        let mut saved = std::mem::take(&mut self.text_saved);
        saved.clear();
        for strip in strips.iter().filter(|strip| !strip.is_empty()) {
            self.surface.copy_out(*strip, &mut saved);
        }
        let result = Self::draw_runs(&self.target, &self.params, &entry.recording, rect, color);
        let mut at = 0;
        for strip in strips.iter().filter(|strip| !strip.is_empty()) {
            at += self.surface.copy_back(*strip, &saved[at..]);
        }
        self.text_saved = saved;
        result
    }

    fn draw_runs(
        target: &IDWriteBitmapRenderTarget,
        params: &IDWriteRenderingParams,
        recording: &Recording,
        rect: Rect,
        color: Color,
    ) -> Result<()> {
        let color = COLORREF(color.colorref());
        for run in &recording.runs {
            // SAFETY: The arrays hold `count` entries from `first` (and the offsets from their own
            // start), as recorded, and live in the cache entry for this call. The font face is
            // bitwise-copied into a ManuallyDrop, so no reference is released, and the target and
            // rendering parameters are live COM objects. `text` puts back the pixels outside
            // the clip.
            unsafe {
                let glyph_run = DWRITE_GLYPH_RUN {
                    fontFace: ManuallyDrop::new(Some(std::ptr::read(&run.face))),
                    fontEmSize: run.em_size,
                    glyphCount: run.count as u32,
                    glyphIndices: recording.indices.as_ptr().add(run.first),
                    glyphAdvances: recording.advances.as_ptr().add(run.first),
                    glyphOffsets: run
                        .offsets
                        .map_or(std::ptr::null(), |at| recording.offsets.as_ptr().add(at)),
                    isSideways: run.sideways,
                    bidiLevel: run.bidi_level,
                };
                target.DrawGlyphRun(
                    rect.left + run.x,
                    rect.top + run.y,
                    run.mode,
                    &glyph_run,
                    params,
                    color,
                    None,
                )?;
            }
        }
        Ok(())
    }

    /// Width of `text` on one line, in DIPs.
    pub(crate) fn measure(&mut self, text: &str, style: TextStyle) -> Result<f32> {
        self.text.width(text, style)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_never_changes_pixels_outside_the_clip() {
        const SENTINEL: u32 = 0x0012_3456;
        let mut g = Graphics::new((240, 80), Dpi::new(96)).unwrap();
        let long = "A very long process name that cannot possibly fit inside its box";
        let cases = [
            // Ellipsis trimming wider than the box, rect inside the clip.
            (
                long,
                TextStyle::Body,
                (30.0, 12.0, 120.0, 30.0),
                (20.0, 5.0, 130.0, 40.0),
            ),
            // Same, rect crossing the clip on every side.
            (
                long,
                TextStyle::Body,
                (10.0, 2.0, 150.0, 45.0),
                (40.0, 10.0, 110.0, 35.0),
            ),
            // Centered and right-aligned, rect crossing the clip.
            (
                "Centered text",
                TextStyle::Center,
                (10.0, 5.0, 150.0, 40.0),
                (50.0, 12.0, 100.0, 30.0),
            ),
            (
                "123,456 KB",
                TextStyle::Numeric,
                (10.0, 5.0, 150.0, 40.0),
                (50.0, 12.0, 100.0, 30.0),
            ),
            // Rect shorter than the line height.
            (
                "Tiny box",
                TextStyle::Center,
                (40.0, 20.0, 110.0, 24.0),
                (45.0, 21.0, 105.0, 23.0),
            ),
            (
                "Section",
                TextStyle::Section,
                (40.0, 15.0, 150.0, 25.0),
                (60.0, 18.0, 120.0, 22.0),
            ),
        ];
        for (index, (text, style, r, c)) in cases.into_iter().enumerate() {
            let rect = Rect {
                left: r.0,
                top: r.1,
                right: r.2,
                bottom: r.3,
            };
            let clip = Rect {
                left: c.0,
                top: c.1,
                right: c.2,
                bottom: c.3,
            };
            for y in 0..g.surface.height {
                g.surface.row(y).fill(SENTINEL);
            }
            g.clip(clip, |g| g.text(text, rect, style, Color::rgb(0xff_ff_ff)))
                .unwrap();
            let inside = g.to_pixels(clip);
            let mut changed_inside = 0;
            for y in 0..g.surface.height {
                for x in 0..g.surface.width {
                    let value = g.surface.row(y)[x as usize];
                    let in_clip = x >= inside.left
                        && x < inside.right
                        && y >= inside.top
                        && y < inside.bottom;
                    if in_clip {
                        changed_inside += usize::from(value != SENTINEL);
                    } else {
                        assert_eq!(value, SENTINEL, "case {index}: pixel ({x}, {y}) changed");
                    }
                }
            }
            assert!(changed_inside > 0, "case {index}: nothing was drawn inside");
        }
    }
}
