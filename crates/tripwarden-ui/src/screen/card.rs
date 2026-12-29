//! The cards that scroll. Each one is laid out from its own top, then moved into place.
use super::{
    Dot, Ink, Measure, Target, TextPiece,
    wrap::{one_line, wrap},
};
use crate::{
    TextStyle,
    metrics::{self as m, Rect},
    view::{ButtonView, CheckState, DetailsView, FindingView, GroupView, StatusView},
};
use windows_core::Result;

const PAD_X: f32 = 16.0;
const PAD_Y: f32 = 14.0;
const DOT_GAP: f32 = 10.0;
/// Longer lines are hard to follow.
const TEXT_MAX: f32 = 760.0;
const HEADLINE: f32 = 22.0;
const TITLE: f32 = 20.0;
const COLUMN_GAP: f32 = 16.0;
const SECTION_GAP: f32 = 14.0;
const ROW_GAP: f32 = 4.0;
const GROUP_HEIGHT: f32 = 44.0;
/// Wide enough to see a check move on.
const PROGRESS_WIDTH: f32 = 168.0;

const SUMMARY_LINES: usize = 3;
const NOTE_LINES: usize = 2;
const MOMENT_LINES: usize = 4;
/// A fingerprint or a long path takes two or three; more is somebody's trick.
const VALUE_LINES: usize = 6;

#[derive(Clone, Debug)]
pub struct ButtonPiece {
    pub rect: Rect,
    pub label: String,
    pub target: Target,
    pub main: bool,
    pub enabled: bool,
    /// From 0 to 1 while the button shows a check at work.
    pub progress: Option<f32>,
}

/// A card and what is inside it.
#[derive(Clone, Debug, Default)]
pub struct Block {
    pub rect: Rect,
    /// Set when the whole card is one control.
    pub target: Option<Target>,
    pub dot: Option<(Rect, Dot)>,
    /// The arrow of a group, and whether the group is open.
    pub chevron: Option<(Rect, bool)>,
    pub texts: Vec<TextPiece>,
    pub buttons: Vec<ButtonPiece>,
    /// Hairlines between the parts of a card: only their top edge counts.
    pub rules: Vec<Rect>,
}

impl Block {
    pub(super) fn move_down(&mut self, by: f32) {
        let texts = self.texts.iter_mut().map(|text| &mut text.rect);
        let buttons = self.buttons.iter_mut().map(|button| &mut button.rect);
        let marks = self.dot.iter_mut().map(|(rect, _)| rect);
        let arrows = self.chevron.iter_mut().map(|(rect, _)| rect);
        for rect in std::iter::once(&mut self.rect)
            .chain(texts)
            .chain(buttons)
            .chain(marks)
            .chain(arrows)
            .chain(&mut self.rules)
        {
            *rect = rect.down(by);
        }
    }
}

/// Lays out cards between two edges.
pub(super) struct Cards<'a> {
    pub(super) left: f32,
    pub(super) right: f32,
    pub(super) measure: &'a mut dyn Measure,
}

impl Cards<'_> {
    fn text_left(&self) -> f32 {
        self.left + PAD_X + m::DOT + DOT_GAP
    }

    fn text_right(&self) -> f32 {
        (self.right - PAD_X).max(self.text_left())
    }

    /// The edge of long texts.
    fn reading_right(&self) -> f32 {
        self.text_right().min(self.text_left() + TEXT_MAX)
    }

    fn block(&self, dot: Option<Dot>, first_line: f32) -> Block {
        let mark = |size: f32| {
            let left = self.left + PAD_X + (m::DOT - size) / 2.0;
            let top = PAD_Y + (first_line - size) / 2.0;
            Rect::new(left, top, left + size, top + size)
        };
        Block {
            dot: dot.map(|dot| (mark(m::DOT), dot)),
            ..Block::default()
        }
    }

    fn close(&self, mut block: Block, y: f32) -> Block {
        block.rect = Rect::new(self.left, 0.0, self.right, y + PAD_Y);
        block
    }

    /// Adds `text` from `y` down, and returns where it ends.
    fn paragraph(
        &mut self,
        block: &mut Block,
        text: &str,
        ink: Ink,
        (left, right): (f32, f32),
        y: f32,
        most: usize,
    ) -> Result<f32> {
        let lines = wrap(text, TextStyle::Body, right - left, most, self.measure)?;
        let mut y = y;
        for text in lines {
            block.texts.push(TextPiece {
                rect: Rect::new(left, y, right, y + m::LINE),
                text,
                style: TextStyle::Body,
                ink,
            });
            y += m::LINE;
        }
        Ok(y)
    }

    pub(super) fn status(&mut self, view: &StatusView) -> Result<Block> {
        let mut block = self.block(Some(Dot::Tone(view.tone)), HEADLINE);
        let left = self.text_left();
        let room = (self.right - self.left) * 0.4;
        let mut width = self.button_width(&view.check.label, room)?;
        if let CheckState::Running { .. } = view.check.state {
            width = width.max(PROGRESS_WIDTH).min(room);
        }
        let button_left = self.text_right() - width;
        let right = self.reading_right().min(button_left - COLUMN_GAP).max(left);

        let mut y = PAD_Y;
        block.texts.push(TextPiece {
            rect: Rect::new(left, y, right, y + HEADLINE),
            text: one_line(&view.headline),
            style: TextStyle::Section,
            ink: Ink::Text,
        });
        y += HEADLINE;
        let reason = match &view.check.state {
            CheckState::Unavailable { reason } => Some(reason),
            _ => None,
        };
        for note in view.notes.iter().chain(reason) {
            let columns = (left, right);
            y = self.paragraph(&mut block, note, Ink::Secondary, columns, y, NOTE_LINES)?;
        }
        y = y.max(PAD_Y + m::BUTTON_HEIGHT);
        let top = (y + PAD_Y - m::BUTTON_HEIGHT) / 2.0;
        block.buttons.push(ButtonPiece {
            rect: Rect::new(button_left, top, self.text_right(), top + m::BUTTON_HEIGHT),
            label: one_line(&view.check.label),
            target: Target::Check,
            main: false,
            enabled: matches!(view.check.state, CheckState::Ready),
            progress: match view.check.state {
                CheckState::Running { done, total } => {
                    Some((done as f64 / total.max(1) as f64).min(1.0) as f32)
                }
                _ => None,
            },
        });
        Ok(self.close(block, y))
    }

    /// One quiet sentence in a card of its own.
    pub(super) fn message(&mut self, text: &str) -> Result<Block> {
        let mut block = self.block(None, m::LINE);
        let columns = (self.text_left(), self.reading_right());
        let y = self.paragraph(
            &mut block,
            text,
            Ink::Secondary,
            columns,
            PAD_Y,
            SUMMARY_LINES,
        )?;
        Ok(self.close(block, y))
    }

    pub(super) fn group(&mut self, view: &GroupView) -> Result<Block> {
        let left = self.text_left();
        let title = one_line(&view.title);
        let title_width = self.measure.width(&title, TextStyle::Header)?.ceil();
        let title_right = (left + title_width).min(self.text_right());
        let line = |left: f32, right: f32| Rect::new(left, 0.0, right.max(left), GROUP_HEIGHT);
        let arrow_left = self.left + PAD_X + (m::DOT - m::CHEVRON) / 2.0;
        let arrow_top = (GROUP_HEIGHT - m::CHEVRON) / 2.0;
        Ok(Block {
            rect: Rect::new(self.left, 0.0, self.right, GROUP_HEIGHT),
            target: Some(Target::Group),
            chevron: Some((
                Rect::new(
                    arrow_left,
                    arrow_top,
                    arrow_left + m::CHEVRON,
                    arrow_top + m::CHEVRON,
                ),
                view.open.is_some(),
            )),
            texts: vec![
                TextPiece {
                    rect: line(left, title_right),
                    text: title,
                    style: TextStyle::Header,
                    ink: Ink::Text,
                },
                TextPiece {
                    rect: line(title_right + m::GAP, self.text_right()),
                    text: one_line(&view.count),
                    style: TextStyle::TabularBody,
                    ink: Ink::Secondary,
                },
            ],
            ..Block::default()
        })
    }

    pub(super) fn finding(&mut self, view: &FindingView) -> Result<Block> {
        let mut block = self.block(Some(Dot::Level(view.level)), TITLE);
        let (left, right) = (self.text_left(), self.text_right());
        let mut y = PAD_Y;

        let when = one_line(&view.when);
        let when_width = self.measure.width(&when, TextStyle::Numeric)?.ceil();
        let when_left = right - when_width.min((right - left) * 0.4);
        block.texts.push(TextPiece {
            rect: Rect::new(left, y, (when_left - COLUMN_GAP).max(left), y + TITLE),
            text: one_line(&view.title),
            style: TextStyle::Header,
            ink: Ink::Level(view.level),
        });
        block.texts.push(TextPiece {
            rect: Rect::new(when_left, y, right, y + TITLE),
            text: when,
            style: TextStyle::Numeric,
            ink: Ink::Secondary,
        });
        y += TITLE + 2.0;

        let columns = (left, self.reading_right());
        y = self.paragraph(
            &mut block,
            &view.summary,
            Ink::Text,
            columns,
            y,
            SUMMARY_LINES,
        )?;
        if !view.buttons.is_empty() {
            y = self.buttons(&mut block, view.id, &view.buttons, y + 10.0)?;
        }
        if let Some(details) = &view.details {
            y = self.details(&mut block, details, y + SECTION_GAP)?;
        }
        Ok(self.close(block, y))
    }

    fn button_width(&mut self, label: &str, room: f32) -> Result<f32> {
        let text = self
            .measure
            .width(&one_line(label), TextStyle::Center)?
            .ceil();
        Ok((text + 2.0 * m::BUTTON_PAD)
            .max(m::BUTTON_MIN_WIDTH)
            .min(room))
    }

    /// The buttons in rows, then why some are off, each reason once.
    fn buttons(
        &mut self,
        block: &mut Block,
        finding: u64,
        buttons: &[ButtonView],
        mut y: f32,
    ) -> Result<f32> {
        let (left, right) = (self.text_left(), self.text_right());
        let mut x = left;
        for (index, button) in buttons.iter().enumerate() {
            let width = self.button_width(&button.label, right - left)?;
            if x > left && x + width > right {
                x = left;
                y += m::BUTTON_HEIGHT + m::GAP;
            }
            block.buttons.push(ButtonPiece {
                rect: Rect::new(x, y, x + width, y + m::BUTTON_HEIGHT),
                label: one_line(&button.label),
                target: Target::Button { finding, index },
                main: button.main,
                enabled: button.off.is_none(),
                progress: None,
            });
            x += width + m::GAP;
        }
        y += m::BUTTON_HEIGHT;
        let mut said: Vec<&str> = Vec::new();
        for reason in buttons.iter().filter_map(|button| button.off.as_deref()) {
            if said.contains(&reason) {
                continue;
            }
            let gap = if said.is_empty() { 6.0 } else { 0.0 };
            let columns = (left, self.reading_right());
            y = self.paragraph(block, reason, Ink::Secondary, columns, y + gap, NOTE_LINES)?;
            said.push(reason);
        }
        Ok(y)
    }

    fn details(&mut self, block: &mut Block, view: &DetailsView, mut y: f32) -> Result<f32> {
        let left = self.text_left();
        block
            .rules
            .push(Rect::new(left, y, self.text_right(), y + 1.0));
        y += SECTION_GAP;
        if !view.timeline.is_empty() {
            let moments = view
                .timeline
                .iter()
                .map(|moment| (moment.time.as_str(), moment.text.as_str()));
            let column = self.widest(moments.clone().map(|(time, _)| time))?;
            let title = &view.timeline_title;
            y = self.table(block, title, moments, column, MOMENT_LINES, y)?;
        }
        let labels = view.sections.iter().flat_map(|section| &section.rows);
        let column = self.widest(labels.map(|row| row.label.as_str()))?;
        for (index, section) in view.sections.iter().enumerate() {
            let rows = section
                .rows
                .iter()
                .map(|row| (row.label.as_str(), row.value.as_str()));
            if index > 0 || !view.timeline.is_empty() {
                y += SECTION_GAP;
            }
            y = self.table(block, &section.title, rows, column, VALUE_LINES, y)?;
        }
        Ok(y)
    }

    /// Width of a first column that holds `texts`, within a third of the card.
    fn widest<'t>(&mut self, texts: impl Iterator<Item = &'t str>) -> Result<f32> {
        let mut widest = 0.0_f32;
        for text in texts {
            let width = self
                .measure
                .width(&one_line(text), TextStyle::TabularBody)?;
            widest = widest.max(width.ceil());
        }
        Ok(widest.min((self.reading_right() - self.text_left()) / 3.0))
    }

    /// A title, then rows of a short secondary text and the text it belongs to.
    fn table<'t>(
        &mut self,
        block: &mut Block,
        title: &str,
        rows: impl Iterator<Item = (&'t str, &'t str)>,
        column: f32,
        most: usize,
        mut y: f32,
    ) -> Result<f32> {
        let (left, right) = (self.text_left(), self.reading_right());
        block.texts.push(TextPiece {
            rect: Rect::new(left, y, right, y + TITLE),
            text: one_line(title),
            style: TextStyle::Header,
            ink: Ink::Text,
        });
        y += TITLE + 2.0;
        for (label, value) in rows {
            block.texts.push(TextPiece {
                rect: Rect::new(left, y, left + column, y + m::LINE),
                text: one_line(label),
                style: TextStyle::TabularBody,
                ink: Ink::Secondary,
            });
            let columns = (left + column + COLUMN_GAP, right);
            let end = self.paragraph(block, value, Ink::Text, columns, y, most)?;
            y = end.max(y + m::LINE) + ROW_GAP;
        }
        Ok(y - ROW_GAP)
    }
}
