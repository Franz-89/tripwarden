// From RustTaskManager, by the same author and under the same licence.
//! Text laid out by DirectWrite and kept as glyph runs.
use super::surface::Px;
use crate::metrics;
use std::{
    collections::HashMap,
    ffi::c_void,
    sync::{Arc, Mutex},
};
use windows::{
    Win32::{Foundation::E_FAIL, Graphics::DirectWrite::*},
    core::{BOOL, IUnknown, IUnknownImpl, PCWSTR, Ref, Result, implement, w},
};

/// Recorded texts kept between frames; the cache grows to cover a frame's texts when more are
/// shown. A live DirectWrite layout holds about 15 KB of private memory, so only its glyph runs
/// (a few hundred bytes) are kept.
const LAYOUT_CAPACITY: usize = 32;
/// Widths kept between layouts: most words of the findings are the same few hundred.
const WIDTH_CAPACITY: usize = 16_384;
const VARIABLE_FONT: PCWSTR = w!("Segoe UI Variable Text");
const STANDARD_FONT: PCWSTR = w!("Segoe UI");
/// Symbol fonts, newest first: Windows 11 ships the first, Windows 10 the second.
const ICON_FONTS: [PCWSTR; 2] = [w!("Segoe Fluent Icons"), w!("Segoe MDL2 Assets")];
/// Size of a glyph of the icon font, in DIPs.
const ICON_SIZE: f32 = 16.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum TextStyle {
    Body,
    Numeric,
    Header,
    TabularBody,
    Tab,
    Center,
    Section,
    /// A glyph of the system icon font (`Graphics::has_icon_font` tells whether there is one).
    Icon,
}

impl TextStyle {
    const ALL: [Self; 8] = [
        Self::Body,
        Self::Numeric,
        Self::Header,
        Self::TabularBody,
        Self::Tab,
        Self::Center,
        Self::Section,
        Self::Icon,
    ];

    fn numeric(self) -> bool {
        matches!(self, Self::Numeric | Self::TabularBody)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct LayoutShape {
    width: u32,
    height: u32,
    style: TextStyle,
}

/// One glyph run captured from a DirectWrite layout, replayed without the layout.
pub(super) struct RecordedRun {
    pub(super) face: IDWriteFontFace,
    pub(super) em_size: f32,
    pub(super) x: f32,
    pub(super) y: f32,
    pub(super) mode: DWRITE_MEASURING_MODE,
    pub(super) sideways: BOOL,
    pub(super) bidi_level: u32,
    /// First entry of this run in the shared glyph arrays of its [`CachedLayout`].
    pub(super) first: usize,
    pub(super) count: usize,
    /// First entry in the shared offset array, when the run has glyph offsets.
    pub(super) offsets: Option<usize>,
}

/// Glyph runs of a laid-out text. Replaying them draws the same pixels as `Draw` on the layout.
#[derive(Default)]
pub(super) struct Recording {
    pub(super) runs: Vec<RecordedRun>,
    pub(super) indices: Vec<u16>,
    pub(super) advances: Vec<f32>,
    pub(super) offsets: Vec<DWRITE_GLYPH_OFFSET>,
}

impl Recording {
    fn take_all(&mut self) -> Self {
        std::mem::take(self)
    }
}

/// How far the ink of a layout extends beyond its layout box, in DIPs (positive = outside).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Overhang {
    left: f32,
    top: f32,
    right: f32,
    bottom: f32,
}

pub(super) struct CachedLayout {
    pub(super) recording: Recording,
    /// Ink extent relative to the layout box, so `text` knows what a draw can touch.
    pub(super) overhang: Overhang,
    last_use: u64,
}

/// Text renderer that only records the glyph runs DirectWrite would draw, at origin (0, 0).
#[implement(IDWriteTextRenderer)]
struct RunRecorder {
    recording: Arc<Mutex<Recording>>,
    pixels_per_dip: f32,
}

impl IDWritePixelSnapping_Impl for RunRecorder_Impl {
    fn IsPixelSnappingDisabled(&self, _context: *const c_void) -> Result<BOOL> {
        Ok(false.into())
    }

    fn GetCurrentTransform(
        &self,
        _context: *const c_void,
        transform: *mut DWRITE_MATRIX,
    ) -> Result<()> {
        // SAFETY: DirectWrite passes a writable matrix for the duration of the call.
        unsafe {
            *transform = DWRITE_MATRIX {
                m11: 1.0,
                m12: 0.0,
                m21: 0.0,
                m22: 1.0,
                dx: 0.0,
                dy: 0.0,
            };
        }
        Ok(())
    }

    fn GetPixelsPerDip(&self, _context: *const c_void) -> Result<f32> {
        Ok(self.pixels_per_dip)
    }
}

impl IDWriteTextRenderer_Impl for RunRecorder_Impl {
    fn DrawGlyphRun(
        &self,
        _context: *const c_void,
        x: f32,
        y: f32,
        mode: DWRITE_MEASURING_MODE,
        run: *const DWRITE_GLYPH_RUN,
        _description: *const DWRITE_GLYPH_RUN_DESCRIPTION,
        _effect: Ref<IUnknown>,
    ) -> Result<()> {
        // SAFETY: The glyph run comes from DirectWrite and stays valid for the call.
        let Some(run) = (unsafe { run.as_ref() }) else {
            return Ok(());
        };
        let Some(face) = run.fontFace.as_ref() else {
            return Ok(());
        };
        let count = run.glyphCount as usize;
        if count == 0 || run.glyphIndices.is_null() || run.glyphAdvances.is_null() {
            return Ok(());
        }
        let Ok(mut recording) = self.recording.lock() else {
            return Err(E_FAIL.into());
        };
        let first = recording.indices.len();
        // SAFETY: A glyph run holds `glyphCount` indices and advances, and the same number of
        // offsets when the pointer is not null; all stay valid for the call.
        let offsets = unsafe {
            recording
                .indices
                .extend_from_slice(std::slice::from_raw_parts(run.glyphIndices, count));
            recording
                .advances
                .extend_from_slice(std::slice::from_raw_parts(run.glyphAdvances, count));
            (!run.glyphOffsets.is_null()).then(|| {
                let start = recording.offsets.len();
                recording
                    .offsets
                    .extend_from_slice(std::slice::from_raw_parts(run.glyphOffsets, count));
                start
            })
        };
        recording.runs.push(RecordedRun {
            face: face.clone(),
            em_size: run.fontEmSize,
            x,
            y,
            mode,
            sideways: run.isSideways,
            bidi_level: run.bidiLevel,
            first,
            count,
            offsets,
        });
        Ok(())
    }

    fn DrawUnderline(
        &self,
        _context: *const c_void,
        _x: f32,
        _y: f32,
        _underline: *const DWRITE_UNDERLINE,
        _effect: Ref<IUnknown>,
    ) -> Result<()> {
        Ok(())
    }

    fn DrawStrikethrough(
        &self,
        _context: *const c_void,
        _x: f32,
        _y: f32,
        _strikethrough: *const DWRITE_STRIKETHROUGH,
        _effect: Ref<IUnknown>,
    ) -> Result<()> {
        Ok(())
    }

    fn DrawInlineObject(
        &self,
        context: *const c_void,
        x: f32,
        y: f32,
        object: Ref<IDWriteInlineObject>,
        sideways: BOOL,
        right_to_left: BOOL,
        effect: Ref<IUnknown>,
    ) -> Result<()> {
        // The only inline object in use is the ellipsis trimming sign.
        let Some(object) = object.as_ref() else {
            return Ok(());
        };
        let renderer: IDWriteTextRenderer = self.to_interface();
        // SAFETY: The object and context are valid for the callback, and the renderer is this
        // live object.
        unsafe {
            object.Draw(
                Some(context),
                &renderer,
                x,
                y,
                sideways.as_bool(),
                right_to_left.as_bool(),
                effect.as_ref(),
            )
        }
    }
}

pub(super) struct Text {
    pub(super) factory: IDWriteFactory,
    family: PCWSTR,
    pub(super) icon_family: Option<PCWSTR>,
    formats: Vec<IDWriteTextFormat>,
    tabular: IDWriteTypography,
    layouts: HashMap<LayoutShape, HashMap<String, CachedLayout>>,
    layout_count: usize,
    widths: HashMap<TextStyle, HashMap<Box<str>, f32>>,
    usage: u64,
    frame_start: u64,
    pub(super) pixels_per_dip: f32,
}

impl Text {
    pub(super) fn new(pixels_per_dip: f32) -> Result<Self> {
        // SAFETY: DirectWrite creates and owns its factory, collection, and typography
        // objects. The font family is a static NUL-terminated string.
        let (factory, family, icon_family, tabular) = unsafe {
            let factory: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?;
            let mut fonts = None;
            factory.GetSystemFontCollection(&mut fonts, false)?;
            let mut found = Default::default();
            if let Some(fonts) = &fonts {
                fonts.FindFamilyName(VARIABLE_FONT, &mut 0, &mut found)?;
            }
            let family = if found.as_bool() {
                VARIABLE_FONT
            } else {
                STANDARD_FONT
            };
            let mut icon_family = None;
            if let Some(fonts) = &fonts {
                for name in ICON_FONTS {
                    let mut present = Default::default();
                    if fonts.FindFamilyName(name, &mut 0, &mut present).is_ok() && present.as_bool()
                    {
                        icon_family = Some(name);
                        break;
                    }
                }
            }
            let tabular = factory.CreateTypography()?;
            tabular.AddFontFeature(DWRITE_FONT_FEATURE {
                nameTag: DWRITE_FONT_FEATURE_TAG_TABULAR_FIGURES,
                parameter: 1,
            })?;
            (factory, family, icon_family, tabular)
        };
        let mut text = Self {
            factory,
            family,
            icon_family,
            tabular,
            formats: Vec::new(),
            layouts: HashMap::new(),
            layout_count: 0,
            widths: HashMap::new(),
            usage: 0,
            frame_start: 0,
            pixels_per_dip,
        };
        text.rebuild_formats()?;
        Ok(text)
    }

    pub(super) fn rebuild_formats(&mut self) -> Result<()> {
        self.formats = TextStyle::ALL
            .into_iter()
            .map(|style| {
                let (size, weight) = match style {
                    TextStyle::Header => (metrics::BODY_TEXT, DWRITE_FONT_WEIGHT_SEMI_BOLD),
                    TextStyle::Tab => (metrics::TAB_TEXT, DWRITE_FONT_WEIGHT_SEMI_BOLD),
                    TextStyle::Section => (metrics::SECTION_TEXT, DWRITE_FONT_WEIGHT_SEMI_BOLD),
                    TextStyle::Icon => (ICON_SIZE, DWRITE_FONT_WEIGHT_NORMAL),
                    _ => (metrics::BODY_TEXT, DWRITE_FONT_WEIGHT_NORMAL),
                };
                let alignment = if style == TextStyle::Numeric {
                    DWRITE_TEXT_ALIGNMENT_TRAILING
                } else if matches!(style, TextStyle::Center | TextStyle::Icon) {
                    DWRITE_TEXT_ALIGNMENT_CENTER
                } else {
                    DWRITE_TEXT_ALIGNMENT_LEADING
                };
                // SAFETY: Both strings are static and NUL terminated, and the trimming structure
                // and its sign are valid for the duration of their calls.
                unsafe {
                    let family = match (style, self.icon_family) {
                        (TextStyle::Icon, Some(icons)) => icons,
                        _ => self.family,
                    };
                    let format = self.factory.CreateTextFormat(
                        family,
                        None,
                        weight,
                        DWRITE_FONT_STYLE_NORMAL,
                        DWRITE_FONT_STRETCH_NORMAL,
                        size,
                        w!(""),
                    )?;
                    format.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP)?;
                    format.SetTextAlignment(alignment)?;
                    format.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER)?;
                    let ellipsis = self.factory.CreateEllipsisTrimmingSign(&format)?;
                    format.SetTrimming(
                        &DWRITE_TRIMMING {
                            granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
                            ..Default::default()
                        },
                        &ellipsis,
                    )?;
                    Ok(format)
                }
            })
            .collect::<Result<_>>()?;
        self.layouts.clear();
        self.layout_count = 0;
        self.widths.clear();
        Ok(())
    }

    fn create_layout(
        &self,
        text: &str,
        width: f32,
        height: f32,
        style: TextStyle,
    ) -> Result<IDWriteTextLayout> {
        let utf16: Vec<_> = text.encode_utf16().collect();
        // SAFETY: DirectWrite copies the string. The typography range covers exactly the
        // provided UTF-16 code units.
        unsafe {
            let format = &self.formats[style as usize];
            let layout = self
                .factory
                .CreateTextLayout(&utf16, format, width, height)?;
            if style.numeric() {
                layout.SetTypography(
                    &self.tabular,
                    DWRITE_TEXT_RANGE {
                        startPosition: 0,
                        length: utf16.len() as u32,
                    },
                )?;
            }
            Ok(layout)
        }
    }

    /// Width of `text` on one line, in DIPs.
    pub(super) fn width(&mut self, text: &str, style: TextStyle) -> Result<f32> {
        if let Some(width) = self.widths.get(&style).and_then(|widths| widths.get(text)) {
            return Ok(*width);
        }
        let layout = self.create_layout(text, metrics::MAX_MEASURE, metrics::TOP, style)?;
        let mut size = DWRITE_TEXT_METRICS::default();
        // SAFETY: The layout is live and the metrics output is writable.
        unsafe { layout.GetMetrics(&mut size)? };
        let widths = self.widths.entry(style).or_default();
        if widths.len() >= WIDTH_CAPACITY {
            widths.clear();
        }
        widths.insert(text.into(), size.width);
        Ok(size.width)
    }

    /// Returns the recorded glyph runs of `text`, laying it out and recording it on a miss.
    pub(super) fn layout(
        &mut self,
        text: &str,
        width: f32,
        height: f32,
        style: TextStyle,
    ) -> Result<&CachedLayout> {
        self.usage += 1;
        let shape = LayoutShape {
            width: width.to_bits(),
            height: height.to_bits(),
            style,
        };
        let known = self
            .layouts
            .get(&shape)
            .is_some_and(|bucket| bucket.contains_key(text));
        if !known {
            let layout = self.create_layout(text, width, height, style)?;
            let recording = Arc::new(Mutex::new(Recording::default()));
            let recorder: IDWriteTextRenderer = RunRecorder {
                recording: Arc::clone(&recording),
                pixels_per_dip: self.pixels_per_dip,
            }
            .into();
            // SAFETY: The recorder ignores the null context and lives through the synchronous
            // Draw call.
            let ink = unsafe {
                layout.Draw(None, &recorder, 0.0, 0.0)?;
                layout.GetOverhangMetrics()?
            };
            drop(recorder);
            let mut recording = recording.lock().map_err(|_| E_FAIL)?.take_all();
            recording.runs.shrink_to_fit();
            recording.indices.shrink_to_fit();
            recording.advances.shrink_to_fit();
            recording.offsets.shrink_to_fit();
            self.layouts.entry(shape).or_default().insert(
                text.to_owned(),
                CachedLayout {
                    recording,
                    overhang: Overhang {
                        left: ink.left,
                        top: ink.top,
                        right: ink.right,
                        bottom: ink.bottom,
                    },
                    last_use: self.usage,
                },
            );
            self.layout_count += 1;
        }
        let bucket = self.layouts.get_mut(&shape).ok_or(E_FAIL)?;
        let entry = bucket.get_mut(text).ok_or(E_FAIL)?;
        entry.last_use = self.usage;
        Ok(entry)
    }

    /// Drops the least recently used layouts beyond the capacity. The capacity covers one
    /// frame of layouts plus a small margin, so a large window does not rebuild them every frame.
    pub(super) fn evict(&mut self) {
        let frame_layouts = (self.usage - self.frame_start) as usize;
        self.frame_start = self.usage;
        let capacity = LAYOUT_CAPACITY.max(frame_layouts + frame_layouts / 8);
        if self.layout_count <= capacity {
            return;
        }
        let mut stamps: Vec<_> = self
            .layouts
            .values()
            .flat_map(|bucket| bucket.values().map(|entry| entry.last_use))
            .collect();
        let cutoff = *stamps.select_nth_unstable(self.layout_count - capacity).1;
        self.layouts.retain(|_, bucket| {
            bucket.retain(|_, entry| entry.last_use >= cutoff);
            !bucket.is_empty()
        });
        self.layout_count = self.layouts.values().map(HashMap::len).sum();
    }
}

/// Extra pixels around the ink: horizontally for the ClearType spread and glyph snapping,
/// vertically for antialiasing.
const INK_MARGIN_X: i32 = 2;

/// Pixels a text draw can touch: the layout box at (`left`, `top`) DIPs, sized `width` x `height`,
/// grown by its ink `overhang` and a small antialias margin, scaled to pixels.
pub(super) fn ink_reach(
    left: f32,
    top: f32,
    width: f32,
    height: f32,
    overhang: Overhang,
    scale: f32,
) -> Px {
    Px {
        left: ((left - overhang.left) * scale).floor() as i32 - INK_MARGIN_X,
        top: ((top - overhang.top) * scale).floor() as i32 - 1,
        right: ((left + width + overhang.right) * scale).ceil() as i32 + INK_MARGIN_X,
        bottom: ((top + height + overhang.bottom) * scale).ceil() as i32 + 1,
    }
}

/// The parts of `reach` outside `clip` as four disjoint rectangles (top, bottom, left, right;
/// empty ones included), so only those pixels need saving around a draw that may overflow.
pub(super) fn outside_strips(reach: Px, clip: Px) -> [Px; 4] {
    let none = Px {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if reach.is_empty() {
        return [none; 4];
    }
    let inside = reach.intersect(clip);
    if inside.is_empty() {
        return [reach, none, none, none];
    }
    [
        Px {
            bottom: inside.top,
            ..reach
        },
        Px {
            top: inside.bottom,
            ..reach
        },
        Px {
            right: inside.left,
            top: inside.top,
            bottom: inside.bottom,
            ..reach
        },
        Px {
            left: inside.right,
            top: inside.top,
            bottom: inside.bottom,
            ..reach
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ink_reach_grows_the_box_by_overhang_and_a_margin() {
        let overhang = Overhang {
            left: 1.0,
            top: 2.0,
            right: 0.5,
            bottom: 0.0,
        };
        let reach = ink_reach(10.0, 20.0, 30.0, 8.0, overhang, 2.0);
        assert_eq!(
            reach,
            Px {
                left: 16,
                top: 35,
                right: 83,
                bottom: 57,
            }
        );
        // No overhang: just the box plus the antialias pixel.
        let plain = ink_reach(10.0, 20.0, 30.0, 8.0, Overhang::default(), 1.0);
        assert_eq!(
            plain,
            Px {
                left: 8,
                top: 19,
                right: 42,
                bottom: 29,
            }
        );
    }

    #[test]
    fn reach_inside_the_clip_needs_no_strips() {
        let clip = Px {
            left: 0,
            top: 0,
            right: 100,
            bottom: 40,
        };
        let reach = ink_reach(10.0, 10.0, 30.0, 10.0, Overhang::default(), 1.0);
        assert!(outside_strips(reach, clip).iter().all(|s| s.is_empty()));
        let crossing = ink_reach(10.0, 10.0, 30.0, 10.0, Overhang::default(), 1.0);
        let tight = Px { top: 12, ..clip };
        assert!(
            outside_strips(crossing, tight)
                .iter()
                .any(|s| !s.is_empty())
        );
    }

    #[test]
    fn outside_strips_cover_exactly_the_part_outside_the_clip() {
        let px = |left, top, right, bottom| Px {
            left,
            top,
            right,
            bottom,
        };
        let covered = |reach: Px, clip: Px| -> Vec<(i32, i32)> {
            let mut points = Vec::new();
            for strip in outside_strips(reach, clip) {
                for y in strip.top..strip.bottom.max(strip.top) {
                    for x in strip.left..strip.right.max(strip.left) {
                        points.push((x, y));
                    }
                }
            }
            points.sort_unstable();
            points
        };
        let expected = |reach: Px, clip: Px| -> Vec<(i32, i32)> {
            let mut points = Vec::new();
            for y in reach.top..reach.bottom {
                for x in reach.left..reach.right {
                    let inside =
                        x >= clip.left && x < clip.right && y >= clip.top && y < clip.bottom;
                    if !inside {
                        points.push((x, y));
                    }
                }
            }
            points.sort_unstable();
            points
        };
        let reach = px(10, 10, 30, 20);
        // Inside, each edge crossed, corners, fully outside, and empty.
        for clip in [
            px(0, 0, 100, 100),
            px(15, 0, 100, 100),
            px(0, 0, 25, 100),
            px(0, 12, 100, 100),
            px(0, 0, 100, 15),
            px(15, 12, 25, 15),
            px(25, 15, 100, 100),
            px(40, 40, 50, 50),
            px(0, 0, 0, 0),
        ] {
            assert_eq!(covered(reach, clip), expected(reach, clip), "{clip:?}");
        }
        assert!(covered(reach, px(0, 0, 100, 100)).is_empty());
        assert!(covered(px(5, 5, 5, 9), px(0, 0, 100, 100)).is_empty());
    }
}
