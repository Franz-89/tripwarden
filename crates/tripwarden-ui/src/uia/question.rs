//! The elements of the window of a decision, and its words in the order in which they are read:
//! the same, all of them, for who looks and for who listens.
use super::{
    page::{around, row},
    tree::{Id, Kind, Lines, Node, Role, Tree, View},
};
use crate::{
    metrics::Rect,
    screen::{Content, Sheet, State, Target},
};
use tripwarden_view::Line;

/// What a card says in one go.
enum Part<'a> {
    Text(&'a str),
    Row(&'a Line),
}

impl Part<'_> {
    fn words(&self) -> String {
        match self {
            Self::Text(text) => (*text).into(),
            Self::Row(line) => row(&line.label, &line.value),
        }
    }

    fn place(&self, lines: &mut Lines<'_>) -> Option<Rect> {
        match self {
            Self::Text(text) => lines.whole(text),
            Self::Row(line) => around(lines.whole(&line.label), lines.whole(&line.value)),
        }
    }
}

/// As the cards of the sheet are laid out.
fn cards<'a>(content: &Content<'a>) -> Vec<Vec<Part<'a>>> {
    let text = |text: &'a String| vec![Part::Text(text)];
    match content {
        Content::Asking(asked) | Content::Working { asked, .. } => {
            let mut cards: Vec<_> = asked.changed.iter().map(text).collect();
            cards.push(text(&asked.title));
            cards.extend(asked.refused.iter().map(text));
            cards.extend(asked.items.iter().map(|item| {
                let lines = item.lines.iter().map(Part::Row);
                std::iter::once(Part::Text(&item.what))
                    .chain(lines)
                    .collect()
            }));
            cards.extend(asked.warnings.iter().map(text));
            cards
        }
        Content::Over { outcome, .. } => {
            let notes = outcome.notes.iter().map(|note| Part::Text(note));
            let first = std::iter::once(Part::Text(&outcome.title)).chain(notes);
            let steps = outcome.steps.iter().map(|step| {
                let lines = step.lines.iter().map(Part::Row);
                [Part::Text(&step.what), Part::Text(&step.ended)]
                    .into_iter()
                    .chain(lines)
                    .collect()
            });
            std::iter::once(first.collect()).chain(steps).collect()
        }
    }
}

/// Everything, to be said aloud or written where nothing can be drawn.
pub(crate) fn words(content: &Content<'_>) -> Vec<String> {
    let cards = cards(content);
    cards.iter().flatten().map(Part::words).collect()
}

/// The words of a button, whole.
fn label<'a>(content: &Content<'a>, target: Target) -> &'a str {
    let confirms = target == Target::Confirm;
    match *content {
        Content::Asking(asked) if confirms => asked.confirm.as_deref().unwrap_or_default(),
        Content::Asking(asked) => &asked.cancel,
        Content::Working { label, .. } if confirms => label,
        Content::Working { close, .. } | Content::Over { close, .. } => close,
    }
}

/// `sheet` is what was laid out for `content`.
pub(crate) fn question(content: &Content<'_>, sheet: &Sheet, state: &State) -> Tree {
    let layout = sheet.page();
    let (stage, title) = match content {
        Content::Asking(asked) => (0, &asked.title),
        Content::Working { asked, .. } => (1, &asked.title),
        Content::Over { outcome, .. } => (2, &outcome.title),
    };
    let mut tree = Tree::default();
    tree.view = View {
        scroll: state.scroll,
        max_scroll: layout.max_scroll,
        viewport: layout.viewport,
        focus: state.focus,
    };
    let id = |kind, index| Id {
        kind,
        page: stage,
        card: 0,
        index,
    };
    let node = Node::new(
        id(Kind::Content, 0),
        Role::Content,
        title.as_str(),
        layout.viewport,
    );
    let inside = tree.add(None, node);
    let mut texts = 0..;
    for (index, (card, block)) in (0..).zip(cards(content).iter().zip(&layout.blocks)) {
        let mut lines = Lines::new(&block.texts, block.top);
        let parent = if card.len() > 1 {
            let rect = block.rect.down(block.top);
            let node = Node::new(id(Kind::Block, index), Role::Group, card[0].words(), rect);
            tree.add(Some(inside), node)
        } else {
            inside
        };
        for (part, index) in card.iter().zip(&mut texts) {
            let rect = part.place(&mut lines).unwrap_or_default();
            let node = Node::new(id(Kind::Text, index), Role::Text, part.words(), rect);
            tree.add(Some(parent), node);
        }
        debug_assert!(lines.is_over(), "lines that belong to no text");
    }
    for button in sheet.buttons() {
        let label = label(content, button.target);
        let id = id(Kind::Control, u32::from(button.target == Target::Cancel));
        let mut node = Node::new(id, Role::Button, label, button.rect);
        node.target = Some(button.target);
        node.enabled = button.enabled;
        tree.add(None, node);
    }
    tree
}
