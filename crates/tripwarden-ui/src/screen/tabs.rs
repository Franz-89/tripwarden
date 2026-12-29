//! The tabs in their capsule.
use super::{Ink, Measure, TabPiece, TextPiece, wrap::one_line};
use crate::{
    TextStyle,
    metrics::{self as m, Rect},
    view::TabView,
};
use windows_core::Result;

const BADGE_HEIGHT: f32 = 16.0;
const BADGE_MIN_WIDTH: f32 = 18.0;
const BADGE_PAD: f32 = 5.0;
const BADGE_GAP: f32 = 6.0;

/// The tabs from the left edge, narrowed together when they would pass `limit`.
pub(super) fn tabs(
    view: &[TabView],
    selected: Option<usize>,
    limit: f32,
    measure: &mut dyn Measure,
) -> Result<Vec<TabPiece>> {
    struct Sizes {
        label: f32,
        badge: f32,
        whole: f32,
    }
    let mut sizes = Vec::new();
    for tab in view {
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
    for (tab, size) in view.iter().zip(sizes) {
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
            text: one_line(&tab.label),
            style: TextStyle::Tab,
            ink: if Some(pieces.len()) == selected {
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
                text: one_line(&badge.count),
                style: TextStyle::Center,
                ink: Ink::Level(badge.level),
            }
        });
        pieces.push(TabPiece {
            page: tab.page,
            rect,
            label,
            badge,
        });
    }
    Ok(pieces)
}
