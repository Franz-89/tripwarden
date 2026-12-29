//! The cards of the settings page.
use super::{
    Ink, Target, TextPiece,
    card::{Block, COLUMN_GAP, Cards, ControlPiece, HEADLINE, Look, NOTE_LINES, PAD_X, PAD_Y},
    wrap::one_line,
};
use crate::{
    TextStyle,
    metrics::{self as m, Rect},
    view::{NoteView, SettingControl, SettingRow, SettingsGroup},
};
use windows_core::Result;

const TITLE_GAP: f32 = 4.0;
const ROW_PAD: f32 = 10.0;
const OPTION_PAD: f32 = 14.0;
/// The height of the capsule around the options, and of the options in it.
const TRACK: f32 = 32.0;
const PARAGRAPH_GAP: f32 = 8.0;
const DESCRIPTION_LINES: usize = 3;
const PARAGRAPH_LINES: usize = 12;

/// A reason that several rows share is said once, at the top.
pub(crate) fn shared_reason(view: &SettingsGroup) -> Option<&str> {
    let reasons = || view.rows.iter().filter_map(|row| row.off.as_deref());
    reasons().find(|reason| reasons().filter(|other| other == reason).count() > 1)
}

impl Cards<'_> {
    fn title(&mut self, block: &mut Block, title: &str) -> f32 {
        block.texts.push(TextPiece {
            rect: Rect::new(self.text_left(), PAD_Y, self.text_right(), PAD_Y + HEADLINE),
            text: one_line(title),
            style: TextStyle::Section,
            ink: Ink::Text,
        });
        PAD_Y + HEADLINE + TITLE_GAP
    }

    pub(super) fn settings(&mut self, view: &SettingsGroup) -> Result<Block> {
        let mut block = Block::default();
        let mut y = self.title(&mut block, &view.title);
        let shared = shared_reason(view);
        if let Some(reason) = shared {
            let columns = (self.text_left(), self.reading_right());
            y = self.paragraph(&mut block, reason, Ink::Secondary, columns, y, NOTE_LINES)?;
        }
        for (index, row) in view.rows.iter().enumerate() {
            if index > 0 {
                let rule = Rect::new(self.text_left(), y, self.text_right(), y + 1.0);
                block.rules.push(rule);
            }
            y = self.setting(&mut block, row, shared, y)?;
        }
        // The last row brings its own margin.
        Ok(self.close(block, y - ROW_PAD))
    }

    /// Title and description on the left, the control on the right. `said` is the reason that is
    /// already at the top of the card.
    fn setting(
        &mut self,
        block: &mut Block,
        view: &SettingRow,
        said: Option<&str>,
        top: f32,
    ) -> Result<f32> {
        let (left, right) = (self.text_left(), self.text_right());
        let first_text = block.texts.len();
        let first_control = block.controls.len();
        let enabled = view.off.is_none();
        let control_left = match &view.control {
            SettingControl::Switch { setting, on } => {
                let rect = Rect::new(right - m::TOGGLE_WIDTH, 0.0, right, m::TOGGLE_HEIGHT);
                block.controls.push(ControlPiece {
                    rect,
                    area: rect,
                    label: String::new(),
                    target: Target::Switch(*setting),
                    look: Look::Switch { on: *on },
                    enabled,
                });
                rect.left
            }
            SettingControl::Link { page, label } => {
                let label = one_line(label);
                let width = self.button_width(&label, (right - left) / 2.0)?;
                let rect = Rect::new(right - width, 0.0, right, m::BUTTON_HEIGHT);
                block.controls.push(ControlPiece {
                    rect,
                    area: rect,
                    label,
                    target: Target::Link(*page),
                    look: Look::Plain,
                    enabled,
                });
                rect.left
            }
            SettingControl::Choice {
                setting,
                options,
                selected,
            } => {
                let labels: Vec<_> = options.iter().map(|option| one_line(option)).collect();
                let mut widths = Vec::new();
                for label in &labels {
                    let text = self.measure.width(label, TextStyle::Center)?.ceil();
                    widths.push(text + 2.0 * OPTION_PAD);
                }
                let wanted = widths.iter().sum::<f32>();
                let room = (right - left) / 2.0 - 2.0 * m::LENS_PAD;
                let factor = (room / wanted.max(1.0)).clamp(0.0, 1.0);
                let start = right - m::LENS_PAD - wanted * factor;
                let mut x = start;
                for (option, (label, width)) in labels.into_iter().zip(widths).enumerate() {
                    let rect = Rect::new(x, m::LENS_PAD, x + width * factor, TRACK - m::LENS_PAD);
                    x = rect.right;
                    block.controls.push(ControlPiece {
                        rect,
                        area: rect,
                        label,
                        target: Target::Choice {
                            setting: *setting,
                            option,
                        },
                        look: Look::Option {
                            selected: option == *selected,
                        },
                        enabled,
                    });
                }
                start - m::LENS_PAD
            }
        };

        let columns = (left, (control_left - COLUMN_GAP).max(left));
        let mut y = top + ROW_PAD;
        block.texts.push(TextPiece {
            rect: Rect::new(columns.0, y, columns.1, y + m::LINE),
            text: one_line(&view.title),
            style: TextStyle::Body,
            ink: Ink::Text,
        });
        y += m::LINE;
        let about = &view.description;
        y = self.paragraph(block, about, Ink::Secondary, columns, y, DESCRIPTION_LINES)?;
        if let Some(reason) = view.off.as_deref()
            && said != Some(reason)
        {
            y = self.paragraph(block, reason, Ink::Secondary, columns, y, NOTE_LINES)?;
        }

        let tall = match view.control {
            SettingControl::Switch { .. } => m::TOGGLE_HEIGHT,
            SettingControl::Link { .. } => m::BUTTON_HEIGHT,
            SettingControl::Choice { .. } => TRACK,
        };
        let bottom = y.max(top + ROW_PAD + tall) + ROW_PAD;
        let middle = (top + bottom) / 2.0;
        // The texts too, when the control is taller.
        let down = (bottom - ROW_PAD - y) / 2.0;
        for text in &mut block.texts[first_text..] {
            text.rect = text.rect.down(down);
        }
        for control in &mut block.controls[first_control..] {
            control.rect = control.rect.down(middle - tall / 2.0);
            control.area = match control.look {
                Look::Switch { .. } => Rect::new(
                    self.left + PAD_X / 2.0,
                    top + 1.0,
                    self.right - PAD_X / 2.0,
                    bottom,
                ),
                _ => control.rect,
            };
        }
        if let SettingControl::Choice { .. } = view.control {
            block.tracks.push(Rect::new(
                control_left,
                middle - TRACK / 2.0,
                right,
                middle + TRACK / 2.0,
            ));
        }
        Ok(bottom)
    }

    pub(super) fn note(&mut self, view: &NoteView) -> Result<Block> {
        let mut block = Block::default();
        let mut y = self.title(&mut block, &view.title);
        let columns = (self.text_left(), self.reading_right());
        for (index, text) in view.paragraphs.iter().enumerate() {
            if index > 0 {
                y += PARAGRAPH_GAP;
            }
            y = self.paragraph(
                &mut block,
                text,
                Ink::Secondary,
                columns,
                y,
                PARAGRAPH_LINES,
            )?;
        }
        Ok(self.close(block, y))
    }
}
