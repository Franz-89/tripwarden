//! The Findings screen. [`Layout`] says where everything goes and what can be clicked; it knows
//! no window, so it can be tested with invented text widths.
use crate::{
    TextStyle,
    metrics::{self as m, Point, Rect},
    view::{Level, ScreenView, Tone},
};
use windows_core::Result;

mod card;
mod paint;
#[cfg(test)]
pub(crate) mod tests;
mod wrap;

pub use card::{Block, ButtonPiece};
use wrap::one_line;

/// Width of a text on one line, in DIPs.
pub trait Measure {
    fn width(&mut self, text: &str, style: TextStyle) -> Result<f32>;
}

impl Measure for crate::gfx::Graphics {
    fn width(&mut self, text: &str, style: TextStyle) -> Result<f32> {
        self.measure(text, style)
    }
}

/// Something the mouse can click or the keyboard can reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Tab(usize),
    Settings,
    Check,
    /// Button `index` of the finding `finding`.
    Button {
        finding: u64,
        index: usize,
    },
    /// Opens and closes the informative findings.
    Group,
    Scrollbar,
}

/// What changes on the screen without a new layout.
#[derive(Clone, Copy, Debug, Default)]
pub struct State {
    /// How far the content is scrolled, in DIPs.
    pub scroll: f32,
    pub hover: Option<Target>,
    /// Shown with a ring; `None` until the keyboard is used.
    pub focus: Option<Target>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ink {
    Text,
    Secondary,
    Level(Level),
}

/// One line of text in its place. What does not fit ends with an ellipsis.
#[derive(Clone, Debug)]
pub struct TextPiece {
    pub rect: Rect,
    pub text: String,
    pub style: TextStyle,
    pub ink: Ink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dot {
    Tone(Tone),
    Level(Level),
}

#[derive(Clone, Debug)]
pub struct TabPiece {
    pub rect: Rect,
    pub label: TextPiece,
    pub badge: Option<TextPiece>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bar {
    pub track: Rect,
    pub thumb: Rect,
}

/// Everything on the screen, in DIPs. `blocks` scroll; their place is the one at the top.
#[derive(Clone, Debug)]
pub struct Layout {
    pub width: f32,
    pub height: f32,
    pub tabs: Vec<TabPiece>,
    pub selected_tab: usize,
    /// The capsule around the tabs.
    pub capsule: Rect,
    pub gear: Rect,
    pub footer: Rect,
    pub footer_text: TextPiece,
    /// Where the content is not covered by the floating bars.
    pub viewport: Rect,
    pub blocks: Vec<Block>,
    pub max_scroll: f32,
}

const BADGE_HEIGHT: f32 = 16.0;
const BADGE_MIN_WIDTH: f32 = 18.0;
const BADGE_PAD: f32 = 5.0;
const BADGE_GAP: f32 = 6.0;
/// From the top bar to the first card.
const CONTENT_TOP: f32 = 4.0;

impl Layout {
    pub fn new(
        view: &ScreenView,
        width: f32,
        height: f32,
        measure: &mut dyn Measure,
    ) -> Result<Self> {
        let top = (m::TOP - m::CAPSULE) / 2.0;
        let right = (width - m::EDGE).max(m::EDGE);
        let gear = Rect::new(right - m::CAPSULE, top, right, top + m::CAPSULE);
        let tabs = tabs(view, gear.left - m::GAP - m::LENS_PAD, measure)?;
        let left = m::EDGE;
        let capsule = Rect::new(
            left,
            top,
            tabs.last().map_or(left, |tab| tab.rect.right + m::LENS_PAD),
            top + m::CAPSULE,
        );

        let viewport = Rect::new(0.0, m::TOP, width, (height - m::STATUS).max(m::TOP));
        let footer = Rect::new(left, viewport.bottom + 4.0, right, viewport.bottom + 30.0);
        let footer_text = TextPiece {
            rect: footer.inset(m::STATUS_INSET, 0.0),
            text: one_line(&view.footer),
            style: TextStyle::TabularBody,
            ink: Ink::Secondary,
        };

        let mut blocks = Vec::new();
        let mut y = viewport.top + CONTENT_TOP;
        let mut place = |mut block: Block| {
            block.move_down(y);
            y = block.rect.bottom + m::GAP;
            blocks.push(block);
        };
        let mut cards = card::Cards {
            left,
            right,
            measure,
        };
        place(cards.status(&view.status)?);
        if let Some(text) = &view.empty {
            place(cards.message(text)?);
        }
        for finding in &view.findings {
            place(cards.finding(finding)?);
        }
        if let Some(group) = &view.informative {
            place(cards.group(group)?);
            for finding in group.open.iter().flatten() {
                place(cards.finding(finding)?);
            }
        }
        Ok(Self {
            width,
            height,
            tabs,
            selected_tab: view.selected_tab,
            capsule,
            gear,
            footer,
            footer_text,
            viewport,
            max_scroll: (y - viewport.bottom).max(0.0),
            blocks,
        })
    }

    pub fn clamp_scroll(&self, scroll: f32) -> f32 {
        scroll.clamp(0.0, self.max_scroll)
    }

    pub fn scrollbar(&self, scroll: f32) -> Option<Bar> {
        let track = Rect {
            left: self.viewport.right - m::SCROLL_HOVER,
            ..self.viewport
        };
        let length = track.height();
        if self.max_scroll <= 0.0 || length <= 0.0 {
            return None;
        }
        let shown =
            (length * length / (length + self.max_scroll)).clamp(m::MIN_THUMB.min(length), length);
        let top = track.top + (length - shown) * (self.clamp_scroll(scroll) / self.max_scroll);
        let thumb = Rect {
            top,
            bottom: top + shown,
            ..track
        };
        Some(Bar { track, thumb })
    }

    /// Every control in reading order, where it is once the content is scrolled, and whether it
    /// can be used.
    pub fn controls(&self, scroll: f32) -> Vec<(Target, Rect, bool)> {
        let scroll = self.clamp_scroll(scroll);
        let tabs = self.tabs.iter().enumerate();
        let mut controls: Vec<_> = tabs
            .map(|(index, tab)| (Target::Tab(index), tab.rect, true))
            .collect();
        controls.push((Target::Settings, self.gear, true));
        for block in &self.blocks {
            controls.extend(
                block
                    .target
                    .map(|target| (target, block.rect.down(-scroll), true)),
            );
            controls.extend(
                block
                    .buttons
                    .iter()
                    .map(|button| (button.target, button.rect.down(-scroll), button.enabled)),
            );
        }
        controls
    }

    /// The stops of the Tab key.
    pub fn focus_order(&self) -> Vec<Target> {
        self.controls(0.0)
            .into_iter()
            .filter_map(|(target, _, enabled)| enabled.then_some(target))
            .collect()
    }

    pub fn hit(&self, point: Point, scroll: f32) -> Option<Target> {
        if let Some(bar) = self.scrollbar(scroll)
            && bar.track.contains(point)
        {
            return Some(Target::Scrollbar);
        }
        let fixed = !self.viewport.contains(point);
        self.controls(scroll)
            .into_iter()
            .find(|&(target, rect, enabled)| {
                let floats = matches!(target, Target::Tab(_) | Target::Settings);
                enabled && floats == fixed && rect.contains(point)
            })
            .map(|(target, ..)| target)
    }
}

/// The tabs from the left edge, narrowed together when they would pass `limit`.
fn tabs(view: &ScreenView, limit: f32, measure: &mut dyn Measure) -> Result<Vec<TabPiece>> {
    struct Sizes {
        label: f32,
        badge: f32,
        whole: f32,
    }
    let mut sizes = Vec::new();
    for tab in &view.tabs {
        let label = measure.width(&tab.label, TextStyle::Tab)?.ceil();
        let badge = match &tab.badge {
            Some(badge) => {
                let text = measure.width(&badge.count, TextStyle::Center)?.ceil();
                (text + 2.0 * BADGE_PAD).max(BADGE_MIN_WIDTH)
            }
            None => 0.0,
        };
        let gap = if badge > 0.0 { BADGE_GAP } else { 0.0 };
        sizes.push(Sizes {
            label,
            badge,
            whole: label + gap + badge + 2.0 * m::TAB_PAD,
        });
    }
    let start = m::EDGE + m::LENS_PAD;
    let wanted: f32 = sizes.iter().map(|size| size.whole).sum();
    let factor = ((limit - start).max(0.0) / wanted.max(1.0)).min(1.0);
    let top = (m::TOP - m::CAPSULE) / 2.0 + m::LENS_PAD;
    let mut left = start;
    let mut pieces = Vec::new();
    for (tab, size) in view.tabs.iter().zip(sizes) {
        let rect = Rect::new(left, top, left + size.whole * factor, m::TOP - top);
        left = rect.right;
        // A narrowed tab gives up its margins first, then the end of its label.
        let gap = if size.badge > 0.0 { BADGE_GAP } else { 0.0 };
        let badge_width = size.badge.min(rect.width());
        let room = (rect.width() - badge_width - gap - 4.0).max(0.0);
        let label_width = size.label.min(room);
        let start = rect.left + (rect.width() - label_width - gap - badge_width) / 2.0;
        let label = TextPiece {
            rect: Rect::new(start, rect.top, start + label_width, rect.bottom),
            text: tab.label.clone(),
            style: TextStyle::Tab,
            ink: if pieces.len() == view.selected_tab {
                Ink::Text
            } else {
                Ink::Secondary
            },
        };
        let badge = tab.badge.as_ref().map(|badge| {
            let left = start + label_width + gap;
            let top = rect.top + (rect.height() - BADGE_HEIGHT) / 2.0;
            TextPiece {
                rect: Rect::new(left, top, left + badge_width, top + BADGE_HEIGHT),
                text: badge.count.clone(),
                style: TextStyle::Center,
                ink: Ink::Level(badge.level),
            }
        });
        pieces.push(TabPiece { rect, label, badge });
    }
    Ok(pieces)
}
