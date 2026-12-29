// From RustTaskManager, by the same author and under the same licence.
//! Sizes in DIPs, and the geometry that turns them into pixels.

pub const DEFAULT_WIDTH: u32 = 1100;
pub const DEFAULT_HEIGHT: u32 = 720;
pub const MIN_WIDTH: u32 = 640;
pub const MIN_HEIGHT: u32 = 400;
pub const DEFAULT_DPI: u32 = 96;

pub const TOP: f32 = 48.0;
/// Distance of the cards and of the capsules from the window edges.
pub const EDGE: f32 = 12.0;
/// Between two cards, and between two buttons.
pub const GAP: f32 = 8.0;
pub const TAB_PAD: f32 = 16.0;
pub const LENS_PAD: f32 = 3.0;
/// Height of the tab capsule and of the gear button.
pub const CAPSULE: f32 = 34.0;
pub const STATUS: f32 = 36.0;
/// Text inset inside the status capsule.
pub const STATUS_INSET: f32 = 14.0;
pub const CARD_RADIUS: f32 = 12.0;
pub const BUTTON_RADIUS: f32 = 8.0;
pub const BUTTON_HEIGHT: f32 = 32.0;
pub const BUTTON_PAD: f32 = 16.0;
pub const BUTTON_MIN_WIDTH: f32 = 96.0;
pub const LINE: f32 = 18.0;
pub const DOT: f32 = 8.0;
pub const CHEVRON: f32 = 10.0;
pub const FOCUS: f32 = 2.0;
pub const SCROLL: f32 = 8.0;
pub const SCROLL_HOVER: f32 = 12.0;
pub const MIN_THUMB: f32 = 24.0;
pub const TOGGLE_WIDTH: f32 = 40.0;
pub const TOGGLE_HEIGHT: f32 = 20.0;

pub const BODY_TEXT: f32 = 12.0;
pub const TAB_TEXT: f32 = 13.0;
pub const SECTION_TEXT: f32 = 15.0;
/// Text wider than this measures as this.
pub const MAX_MEASURE: f32 = 4096.0;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Point {
    pub x: f32,
    pub y: f32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl Rect {
    pub const fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub fn inset(self, x: f32, y: f32) -> Self {
        Self::new(self.left + x, self.top + y, self.right - x, self.bottom - y)
    }

    pub fn expand(self, amount: f32) -> Self {
        self.inset(-amount, -amount)
    }

    pub fn down(self, amount: f32) -> Self {
        Self::new(
            self.left,
            self.top + amount,
            self.right,
            self.bottom + amount,
        )
    }

    pub fn width(self) -> f32 {
        (self.right - self.left).max(0.0)
    }

    pub fn height(self) -> f32 {
        (self.bottom - self.top).max(0.0)
    }

    pub fn contains(self, point: Point) -> bool {
        point.x >= self.left && point.x < self.right && point.y >= self.top && point.y < self.bottom
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dpi(u32);

impl Dpi {
    pub fn new(value: u32) -> Self {
        Self(if value == 0 { DEFAULT_DPI } else { value })
    }

    pub fn value(self) -> u32 {
        self.0
    }

    pub fn scale(self) -> f32 {
        self.0 as f32 / DEFAULT_DPI as f32
    }

    pub fn pixels(self, dip: f32) -> i32 {
        (dip * self.scale()).round() as i32
    }

    pub fn dips(self, px: i32) -> f32 {
        px as f32 / self.scale()
    }
}
