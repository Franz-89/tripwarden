//! What the window of a decision shows: cards that scroll, and under them the buttons, always in
//! sight. Unlike on a page nothing is ever cut: whoever confirms has everything before them.
use super::{
    Ink, Layout, Measure, State, Target, TextPiece,
    card::{Block, COLUMN_GAP, Cards, ControlPiece, DOT_INDENT, HEADLINE, Look, PAD_X, PAD_Y},
    wrap::{one_line, wrap},
};
use crate::{
    TextStyle,
    metrics::{self as m, Point, Rect},
};
use tripwarden_view::{Confirmation, Line, Mark, Outcome, Tone};
use windows_core::Result;

/// The strip of the buttons.
const BAR: f32 = 2.0 * m::EDGE + m::BUTTON_HEIGHT;
const ROW_GAP: f32 = 6.0;
const NOTE_GAP: f32 = 8.0;
const TITLE_LINE: f32 = 20.0;
/// Drawn beside the text, the width measured word by word can be a little short.
const SPARE: f32 = 8.0;

/// What there is to say.
#[derive(Clone, Copy, Debug)]
pub enum Content<'a> {
    Asking(&'a Confirmation),
    /// Confirmed, and not over yet.
    Working {
        asked: &'a Confirmation,
        /// In the place of the words of the button that was pressed.
        label: &'a str,
        close: &'a str,
    },
    Over {
        outcome: &'a Outcome,
        close: &'a str,
    },
}

/// Everything in the window of a decision, in DIPs.
#[derive(Clone, Debug, Default)]
pub struct Sheet {
    /// Only the part that scrolls.
    pub(super) page: Layout,
    /// From left to right. The one that confirms is off until it may be pressed.
    pub(super) buttons: Vec<ControlPiece>,
    /// Where the cards end.
    tall: f32,
}

impl Sheet {
    pub fn new(
        content: &Content<'_>,
        width: f32,
        height: f32,
        measure: &mut dyn Measure,
    ) -> Result<Self> {
        let (left, right) = (m::EDGE, (width - m::EDGE).max(m::EDGE));
        let mut cards = Cards {
            left,
            right,
            indent: DOT_INDENT,
            measure,
        };
        let mut blocks = Vec::new();
        let mut y = m::EDGE;
        for mut block in cards.sheet(content)? {
            block.top = y;
            y += block.rect.bottom + m::GAP;
            blocks.push(block);
        }
        let tall = y - m::GAP + m::EDGE;
        let viewport = Rect::new(0.0, 0.0, width, (height - BAR).max(0.0));
        let buttons = cards.sheet_buttons(content, viewport.bottom + m::EDGE)?;
        Ok(Self {
            page: Layout {
                width,
                height,
                viewport,
                blocks,
                max_scroll: (tall - viewport.bottom).max(0.0),
                ..Layout::default()
            },
            buttons,
            tall,
        })
    }

    /// The height that shows everything at once.
    pub fn whole_height(&self) -> f32 {
        self.tall + BAR
    }

    /// The part that scrolls.
    pub(crate) fn page(&self) -> &Layout {
        &self.page
    }

    pub(crate) fn buttons(&self) -> &[ControlPiece] {
        &self.buttons
    }

    /// Whether the last card is all in sight.
    pub(crate) fn at_the_end(&self, scroll: f32) -> bool {
        // Less than a line: rounding must not keep the button off.
        self.page.clamp_scroll(scroll) >= self.page.max_scroll - 1.0
    }

    pub fn allow_confirming(&mut self, allowed: bool) {
        for button in &mut self.buttons {
            if button.target == Target::Confirm {
                button.enabled = allowed;
            }
        }
    }

    pub(crate) fn usable(&self, target: Target) -> bool {
        let mut buttons = self.buttons.iter();
        buttons.any(|button| button.target == target && button.enabled)
    }

    /// The buttons that can be pressed, from left to right.
    pub(crate) fn targets(&self) -> impl Iterator<Item = Target> {
        let buttons = self.buttons.iter().filter(|button| button.enabled);
        buttons.map(|button| button.target)
    }

    pub(crate) fn hit(&self, point: Point, state: &State) -> Option<Target> {
        if let Some(bar) = self.page.scrollbar(state.scroll)
            && bar.track.contains(point)
        {
            return Some(Target::Scrollbar);
        }
        let mut buttons = self.buttons.iter();
        let button = buttons.find(|button| button.enabled && button.area.contains(point))?;
        Some(button.target)
    }

    #[cfg(test)]
    pub(crate) fn button(&self, target: Target) -> Option<Rect> {
        let mut buttons = self.buttons.iter();
        let button = buttons.find(|button| button.target == target)?;
        Some(button.rect)
    }

    /// Every text in the cards, joined as it is read.
    #[cfg(test)]
    pub(crate) fn text(&self) -> String {
        let texts = self.page.blocks.iter().flat_map(|block| &block.texts);
        texts.map(|piece| piece.text.as_str()).collect()
    }
}

/// How a text of the sheet looks.
type Voice = (TextStyle, Ink, f32);
const TITLE: Voice = (TextStyle::Section, Ink::Text, HEADLINE);
const HEADING: Voice = (TextStyle::Header, Ink::Text, TITLE_LINE);
const BODY: Voice = (TextStyle::Body, Ink::Text, m::LINE);
const QUIET: Voice = (TextStyle::Body, Ink::Secondary, m::LINE);

impl Cards<'_> {
    fn sheet(&mut self, content: &Content<'_>) -> Result<Vec<Block>> {
        match content {
            Content::Asking(asked) | Content::Working { asked, .. } => self.asked(asked),
            Content::Over { outcome, .. } => self.over(outcome),
        }
    }

    fn asked(&mut self, view: &Confirmation) -> Result<Vec<Block>> {
        let mut blocks = Vec::new();
        if let Some(changed) = &view.changed {
            blocks.push(self.sentences(Some(Tone::Attention), &[(changed, HEADING)])?);
        }
        blocks.push(self.sentences(None, &[(&view.title, TITLE)])?);
        if let Some(refused) = &view.refused {
            blocks.push(self.sentences(Some(Tone::Bad), &[(refused, BODY)])?);
        }
        for item in &view.items {
            blocks.push(self.thing(None, &item.what, &item.lines, None)?);
        }
        for warning in &view.warnings {
            blocks.push(self.sentences(Some(Tone::Attention), &[(warning, BODY)])?);
        }
        Ok(blocks)
    }

    fn over(&mut self, view: &Outcome) -> Result<Vec<Block>> {
        let notes = view.notes.iter().map(|note| (note.as_str(), BODY));
        let told: Vec<_> = [(view.title.as_str(), TITLE)]
            .into_iter()
            .chain(notes)
            .collect();
        let mut blocks = vec![self.sentences(Some(view.tone), &told)?];
        for step in &view.steps {
            let ended = Some(step.ended.as_str());
            blocks.push(self.thing(Some(step.tone), &step.what, &step.lines, ended)?);
        }
        Ok(blocks)
    }

    /// A card of sentences, one under the other.
    fn sentences(&mut self, tone: Option<Tone>, texts: &[(&str, Voice)]) -> Result<Block> {
        let first = texts.first().map_or(m::LINE, |(_, (.., line))| *line);
        let mut block = self.marked(tone.map(Mark::Tone), first);
        let columns = self.columns(tone.is_some());
        let mut y = PAD_Y;
        for (index, (text, voice)) in texts.iter().enumerate() {
            if index > 0 {
                y += NOTE_GAP;
            }
            y = self.whole(&mut block, text, *voice, columns, y)?;
        }
        Ok(self.close(block, y))
    }

    /// One of the things to do, or how it ended.
    fn thing(
        &mut self,
        tone: Option<Tone>,
        what: &str,
        lines: &[Line],
        ended: Option<&str>,
    ) -> Result<Block> {
        let mut block = self.marked(tone.map(Mark::Tone), TITLE_LINE);
        let columns = self.columns(tone.is_some());
        let mut y = self.whole(&mut block, what, HEADING, columns, PAD_Y)?;
        if let Some(ended) = ended {
            y = self.whole(&mut block, ended, BODY, columns, y + 2.0)?;
        }
        let (left, right) = columns;
        let mut labels = 0.0_f32;
        for line in lines {
            let label = self.measure.width(&line.label, TextStyle::Body)?;
            labels = labels.max(label.ceil());
        }
        let middle = left + labels.min((right - left) / 3.0);
        for line in lines {
            y += ROW_GAP;
            let label = self.whole(&mut block, &line.label, QUIET, (left, middle), y)?;
            let columns = (middle + COLUMN_GAP, right);
            y = self
                .whole(&mut block, &line.value, BODY, columns, y)?
                .max(label);
        }
        Ok(self.close(block, y))
    }

    /// The edges of the texts, which leave room for a dot only where there is one.
    fn columns(&self, dot: bool) -> (f32, f32) {
        let left = if dot {
            self.text_left()
        } else {
            self.left + PAD_X
        };
        (left, (self.right - PAD_X - SPARE).max(left))
    }

    /// Adds `text` on as many lines as it takes, and returns where it ends.
    fn whole(
        &mut self,
        block: &mut Block,
        text: &str,
        (style, ink, line): Voice,
        (left, right): (f32, f32),
        mut y: f32,
    ) -> Result<f32> {
        for text in wrap(text, style, right - left, usize::MAX, self.measure)? {
            block.texts.push(TextPiece {
                rect: Rect::new(left, y, right + SPARE, y + line),
                text,
                style,
                ink,
            });
            y += line;
        }
        Ok(y)
    }

    fn sheet_buttons(&mut self, content: &Content<'_>, top: f32) -> Result<Vec<ControlPiece>> {
        let (confirm, cancel) = match content {
            Content::Asking(asked) => (asked.confirm.as_deref(), asked.cancel.as_str()),
            Content::Working { label, close, .. } => (Some(*label), *close),
            Content::Over { close, .. } => (None, *close),
        };
        let room = (self.right - self.left - m::GAP) / 2.0;
        let mut buttons = Vec::new();
        let mut edge = self.right;
        // From the right edge: the one that does nothing, then the one that confirms.
        for (label, target, look) in [
            (Some(cancel), Target::Cancel, Look::Main),
            (confirm, Target::Confirm, Look::Plain),
        ] {
            let Some(label) = label.map(one_line) else {
                continue;
            };
            let width = self.button_width(&label, room)?;
            let rect = Rect::new(edge - width, top, edge, top + m::BUTTON_HEIGHT);
            buttons.push(ControlPiece {
                rect,
                area: rect,
                label,
                target,
                look,
                enabled: target == Target::Cancel,
            });
            edge -= width + m::GAP;
        }
        buttons.reverse();
        Ok(buttons)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::tests::Wide;
    use tripwarden_view::Item;

    fn confirmation(value: &str) -> Confirmation {
        Confirmation {
            changed: None,
            title: "Do this?".into(),
            items: vec![Item {
                what: "Move this file".into(),
                lines: vec![Line {
                    label: "File".into(),
                    value: value.into(),
                }],
            }],
            warnings: vec!["Careful.".into()],
            confirm: Some("Go ahead".into()),
            refused: None,
            cancel: "Cancel".into(),
        }
    }

    #[test]
    fn a_long_value_is_there_to_its_last_character() {
        let path: String = (0..3000)
            .map(|n| char::from(b'a' + (n % 26) as u8))
            .collect();
        let asked = confirmation(&path);
        for width in [300.0, 620.0, 1200.0] {
            let sheet = Sheet::new(&Content::Asking(&asked), width, 400.0, &mut Wide).unwrap();
            assert!(sheet.text().contains(&path), "{width}");
            assert!(!sheet.text().contains('…'));
            for block in &sheet.page.blocks {
                for piece in &block.texts {
                    assert!(piece.rect.right <= block.rect.right, "{piece:?}");
                    let shown = Wide.width(&piece.text, piece.style).unwrap();
                    assert!(shown <= piece.rect.width(), "{piece:?}");
                }
            }
        }
    }

    #[test]
    fn what_changed_comes_first() {
        let mut asked = confirmation("x");
        asked.changed = Some("Something changed.".into());
        let sheet = Sheet::new(&Content::Asking(&asked), 620.0, 400.0, &mut Wide).unwrap();
        assert!(sheet.text().starts_with("Something changed.Do this?"));
    }

    #[test]
    fn the_buttons_stay_in_the_window_whatever_its_size() {
        let mut asked = confirmation(&"long ".repeat(400));
        asked.confirm = Some("a very long label ".repeat(20));
        for (width, height) in [(300.0, 200.0), (620.0, 400.0), (2000.0, 60.0)] {
            let content = Content::Asking(&asked);
            let sheet = Sheet::new(&content, width, height, &mut Wide).unwrap();
            let [confirm, cancel] =
                [Target::Confirm, Target::Cancel].map(|target| sheet.button(target).unwrap());
            assert!(confirm.left >= 0.0 && confirm.right < cancel.left);
            assert!(cancel.right <= width);
            assert!(cancel.bottom <= height.max(BAR));
            assert!(cancel.top >= sheet.page.viewport.bottom);
            assert!(!sheet.usable(Target::Confirm) && sheet.usable(Target::Cancel));
        }
    }

    #[test]
    fn the_whole_height_needs_no_scrolling() {
        let asked = confirmation(&"word ".repeat(300));
        let content = Content::Asking(&asked);
        let small = Sheet::new(&content, 620.0, 300.0, &mut Wide).unwrap();
        assert!(small.page.max_scroll > 0.0 && !small.at_the_end(0.0));
        assert!(small.at_the_end(small.page.max_scroll));
        let whole = small.whole_height();
        let sheet = Sheet::new(&content, 620.0, whole, &mut Wide).unwrap();
        assert!(sheet.at_the_end(0.0));
    }
}
