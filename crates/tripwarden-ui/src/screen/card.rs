//! The cards that scroll. Each one is laid out from its own top; the layout stacks them.
use super::{
    Ink, List, Measure, Target, TextPiece,
    wrap::{one_line, wrap},
};
use crate::{
    TextStyle,
    metrics::{self as m, Rect},
    view::{
        ButtonKind, ButtonView, CardView, CheckState, DetailsView, GroupView, HeaderView, Mark,
        MoreView, StatusView,
    },
};
use windows_core::Result;

pub(super) const PAD_X: f32 = 16.0;
pub(super) const PAD_Y: f32 = 14.0;
/// From the edge of a dot to the text beside it.
const DOT_GAP: f32 = 10.0;
/// How much a dot moves the text of a card to the right.
pub(super) const DOT_INDENT: f32 = m::DOT + DOT_GAP;
/// Longer lines are hard to follow.
const TEXT_MAX: f32 = 760.0;
pub(super) const HEADLINE: f32 = 22.0;
const TITLE: f32 = 20.0;
pub(super) const COLUMN_GAP: f32 = 16.0;
const SECTION_GAP: f32 = 14.0;
const ROW_GAP: f32 = 4.0;
const GROUP_HEIGHT: f32 = 44.0;
/// Wide enough to see a check move on.
const PROGRESS_WIDTH: f32 = 168.0;

const SUMMARY_LINES: usize = 3;
pub(super) const NOTE_LINES: usize = 2;
const MOMENT_LINES: usize = 4;
/// A fingerprint or a long path takes two or three; more is somebody's trick.
const VALUE_LINES: usize = 6;
/// Room for the longest path that Windows allows.
const PATH_LINES: usize = 600;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Look {
    Plain,
    /// The suggested choice.
    Main,
    /// A check at work, from 0 to 1.
    Progress(f32),
    /// One of the options of a choice.
    Option {
        selected: bool,
    },
    Switch {
        on: bool,
    },
}

#[derive(Clone, Debug)]
pub struct ControlPiece {
    pub rect: Rect,
    /// Where a click counts, when it is more than `rect`.
    pub area: Rect,
    pub label: String,
    pub target: Target,
    pub look: Look,
    pub enabled: bool,
}

/// A card and what is inside it, measured from the top of the card.
#[derive(Clone, Debug, Default)]
pub struct Block {
    /// The card that can be opened, when this is one.
    pub card: Option<u64>,
    /// Text on the bare background, with no card around it.
    pub bare: bool,
    /// Set when the whole card is one control.
    pub target: Option<Target>,
    pub rect: Rect,
    /// Where the top of the card is when nothing is scrolled.
    pub top: f32,
    pub dot: Option<(Rect, Mark)>,
    /// The arrow of a group, and whether the group is open.
    pub chevron: Option<(Rect, bool)>,
    pub texts: Vec<TextPiece>,
    pub controls: Vec<ControlPiece>,
    /// The capsules behind the options of the choices.
    pub tracks: Vec<Rect>,
    /// Hairlines between the parts of a card: only their top edge counts.
    pub rules: Vec<Rect>,
}

/// Lays out cards between two edges.
pub(super) struct Cards<'a> {
    pub(super) left: f32,
    pub(super) right: f32,
    /// Room on the left of the texts for a dot, the same for the whole page.
    pub(super) indent: f32,
    pub(super) measure: &'a mut dyn Measure,
}

impl Cards<'_> {
    pub(super) fn text_left(&self) -> f32 {
        self.left + PAD_X + self.indent
    }

    pub(super) fn text_right(&self) -> f32 {
        (self.right - PAD_X).max(self.text_left())
    }

    /// The edge of long texts.
    pub(super) fn reading_right(&self) -> f32 {
        self.text_right().min(self.text_left() + TEXT_MAX)
    }

    pub(super) fn marked(&self, mark: Option<Mark>, first_line: f32) -> Block {
        let left = self.left + PAD_X;
        let top = PAD_Y + (first_line - m::DOT) / 2.0;
        let dot = Rect::new(left, top, left + m::DOT, top + m::DOT);
        Block {
            dot: mark.map(|mark| (dot, mark)),
            ..Block::default()
        }
    }

    pub(super) fn close(&self, mut block: Block, y: f32) -> Block {
        block.rect = Rect::new(self.left, 0.0, self.right, y + PAD_Y);
        block
    }

    /// Adds `text` from `y` down, and returns where it ends.
    pub(super) fn paragraph(
        &mut self,
        block: &mut Block,
        text: &str,
        ink: Ink,
        (left, right): (f32, f32),
        mut y: f32,
        most: usize,
    ) -> Result<f32> {
        for text in wrap(text, TextStyle::Body, right - left, most, self.measure)? {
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

    pub(super) fn button_width(&mut self, label: &str, room: f32) -> Result<f32> {
        let text = self.measure.width(label, TextStyle::Center)?.ceil();
        Ok((text + 2.0 * m::BUTTON_PAD)
            .max(m::BUTTON_MIN_WIDTH)
            .min(room))
    }

    /// The top of a page that is not a tab: the way back, then where we are.
    pub(super) fn header(&mut self, view: &HeaderView) -> Result<Block> {
        let label = one_line(&view.back);
        let width = self.button_width(&label, (self.right - self.left) / 2.0)?;
        let back = Rect::new(self.left, 0.0, self.left + width, m::BUTTON_HEIGHT);
        let left = back.right + COLUMN_GAP;
        Ok(Block {
            bare: true,
            rect: Rect::new(self.left, 0.0, self.right, m::BUTTON_HEIGHT),
            texts: vec![TextPiece {
                rect: Rect::new(left, 0.0, self.right.max(left), m::BUTTON_HEIGHT),
                text: one_line(&view.title),
                style: TextStyle::Section,
                ink: Ink::Text,
            }],
            controls: vec![ControlPiece {
                rect: back,
                area: back,
                label,
                target: Target::Back,
                look: Look::Plain,
                enabled: true,
            }],
            ..Block::default()
        })
    }

    pub(super) fn status(&mut self, view: &StatusView) -> Result<Block> {
        let mut block = self.marked(Some(Mark::Tone(view.tone)), HEADLINE);
        let left = self.text_left();
        let label = one_line(&view.check.label);
        let room = (self.right - self.left) * 0.3;
        let mut width = self.button_width(&label, room)?;
        let (look, stop) = match &view.check.state {
            CheckState::Running { done, total, stop } => {
                width = width.max(PROGRESS_WIDTH).min(room);
                let progress = (*done as f64 / (*total).max(1) as f64).min(1.0);
                (Look::Progress(progress as f32), stop.as_deref())
            }
            _ => (Look::Plain, None),
        };
        // From the right edge: the button that stops, then the check.
        let mut buttons = Vec::new();
        let mut edge = self.text_right();
        if let Some(stop) = stop {
            let label = one_line(stop);
            let width = self.button_width(&label, room)?;
            buttons.push((edge - width, width, label, Target::StopCheck, Look::Plain));
            edge -= width + m::GAP;
        }
        buttons.push((edge - width, width, label, Target::Check, look));
        let right = self
            .reading_right()
            .min(edge - width - COLUMN_GAP)
            .max(left);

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
        // A headline alone is lower than the button: both on the same middle line.
        let down = ((PAD_Y + m::BUTTON_HEIGHT - y) / 2.0).max(0.0);
        for text in &mut block.texts {
            text.rect = text.rect.down(down);
        }
        if let Some((dot, _)) = &mut block.dot {
            *dot = dot.down(down);
        }
        y = y.max(PAD_Y + m::BUTTON_HEIGHT);
        let top = (y + PAD_Y - m::BUTTON_HEIGHT) / 2.0;
        for (left, width, label, target, look) in buttons.into_iter().rev() {
            let rect = Rect::new(left, top, left + width, top + m::BUTTON_HEIGHT);
            block.controls.push(ControlPiece {
                rect,
                area: rect,
                label,
                target,
                look,
                enabled: target == Target::StopCheck
                    || matches!(view.check.state, CheckState::Ready),
            });
        }
        Ok(self.close(block, y))
    }

    /// One quiet sentence in a card of its own.
    pub(super) fn message(&mut self, text: &str) -> Result<Block> {
        let mut block = Block::default();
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

    /// The button after the last card of a list that goes on.
    pub(super) fn more(&mut self, view: &MoreView, list: List) -> Result<Block> {
        let label = one_line(&view.label);
        let width = self.button_width(&label, self.right - self.left)?;
        let left = (self.left + self.right - width) / 2.0;
        let rect = Rect::new(left, 0.0, left + width, m::BUTTON_HEIGHT);
        Ok(Block {
            bare: true,
            rect: Rect::new(self.left, 0.0, self.right, m::BUTTON_HEIGHT),
            controls: vec![ControlPiece {
                rect,
                area: rect,
                label,
                target: Target::More(list),
                look: Look::Plain,
                enabled: !view.waiting,
            }],
            ..Block::default()
        })
    }

    pub(super) fn group(&mut self, view: &GroupView, target: Target) -> Result<Block> {
        let left = self.text_left();
        let title = one_line(&view.title);
        let title_width = self.measure.width(&title, TextStyle::Header)?.ceil();
        let title_right = (left + title_width).min(self.text_right());
        let line = |left: f32, right: f32| Rect::new(left, 0.0, right.max(left), GROUP_HEIGHT);
        let arrow_left = self.left + PAD_X + (m::DOT - m::CHEVRON) / 2.0;
        let arrow_top = (GROUP_HEIGHT - m::CHEVRON) / 2.0;
        Ok(Block {
            rect: Rect::new(self.left, 0.0, self.right, GROUP_HEIGHT),
            target: Some(target),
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

    pub(super) fn card(&mut self, view: &CardView) -> Result<Block> {
        let mut block = self.marked(view.mark, TITLE);
        block.card = Some(view.id);
        let (left, right) = (self.text_left(), self.text_right());
        let mut y = PAD_Y;

        let when = one_line(&view.when);
        let when_width = self.measure.width(&when, TextStyle::Numeric)?.ceil();
        let when_left = right - when_width.min((right - left) * 0.4);
        block.texts.push(TextPiece {
            rect: Rect::new(left, y, (when_left - COLUMN_GAP).max(left), y + TITLE),
            text: one_line(&view.title),
            style: TextStyle::Header,
            ink: match view.mark {
                Some(Mark::Level(level)) => Ink::Level(level),
                _ => Ink::Text,
            },
        });
        block.texts.push(TextPiece {
            rect: Rect::new(when_left, y, right, y + TITLE),
            text: when,
            style: TextStyle::Numeric,
            ink: Ink::Secondary,
        });
        y += TITLE + 2.0;

        let columns = (left, self.reading_right());
        if let Some(path) = &view.path {
            y = self.paragraph(&mut block, path, Ink::Text, columns, y, PATH_LINES)?;
        }
        let ink = if view.path.is_some() {
            Ink::Secondary
        } else {
            Ink::Text
        };
        y = self.paragraph(&mut block, &view.summary, ink, columns, y, SUMMARY_LINES)?;
        if !view.buttons.is_empty() {
            y = self.buttons(&mut block, view.id, &view.buttons, y + 10.0)?;
        }
        if let Some(details) = &view.details {
            y = self.details(&mut block, details, y + SECTION_GAP)?;
        }
        Ok(self.close(block, y))
    }

    /// The buttons in rows, then why some are off, each reason once.
    fn buttons(
        &mut self,
        block: &mut Block,
        card: u64,
        buttons: &[ButtonView],
        mut y: f32,
    ) -> Result<f32> {
        let (left, right) = (self.text_left(), self.text_right());
        let mut x = left;
        for button in buttons {
            let label = one_line(&button.label);
            let width = self.button_width(&label, right - left)?;
            if x > left && x + width > right {
                x = left;
                y += m::BUTTON_HEIGHT + m::GAP;
            }
            let rect = Rect::new(x, y, x + width, y + m::BUTTON_HEIGHT);
            block.controls.push(ControlPiece {
                rect,
                area: rect,
                label,
                target: match button.kind {
                    ButtonKind::Details => Target::Details(card),
                    ButtonKind::Main | ButtonKind::Plain => Target::Button {
                        card,
                        button: button.id,
                    },
                },
                look: match button.kind {
                    ButtonKind::Main => Look::Main,
                    ButtonKind::Details | ButtonKind::Plain => Look::Plain,
                },
                enabled: button.off.is_none(),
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
        // Without labels there is no column for them.
        let gap = if column > 0.0 { COLUMN_GAP } else { 0.0 };
        for (label, value) in rows {
            block.texts.push(TextPiece {
                rect: Rect::new(left, y, left + column, y + m::LINE),
                text: one_line(label),
                style: TextStyle::TabularBody,
                ink: Ink::Secondary,
            });
            let columns = (left + column + gap, right);
            let end = self.paragraph(block, value, Ink::Text, columns, y, most)?;
            y = end.max(y + m::LINE) + ROW_GAP;
        }
        Ok(y - ROW_GAP)
    }
}
