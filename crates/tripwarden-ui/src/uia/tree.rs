//! What a screen reader finds in a window, with no COM: elements inside elements, made from what
//! is drawn. The places are those of the content before it scrolls, so scrolling makes no new
//! tree.
use crate::{
    metrics::{Point, Rect},
    screen::{Target, TextPiece},
};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Tabs,
    Tab,
    Settings,
    Content,
    Footer,
    Block,
    Text,
    Control,
    Choice,
}

/// Stays the same as long as the thing it names is there, so that a reader keeps its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Id {
    pub(crate) kind: Kind,
    /// The page, or the stage of a decision.
    pub(crate) page: u8,
    /// The card around it; 0 when it has none.
    pub(crate) card: u64,
    /// Among those of its kind, there.
    pub(crate) index: u32,
}

impl Id {
    /// As Windows wants it, after its own mark.
    pub(crate) fn runtime(self) -> [i32; 5] {
        let [low, high] = [self.card as u32, (self.card >> 32) as u32];
        let place = (self.kind as i32) << 8 | i32::from(self.page);
        [3, place, low as i32, high as i32, self.index as i32]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Tabs,
    Tab,
    Button,
    Switch,
    /// One of the options of a choice.
    Option,
    Group,
    Text,
    /// What scrolls.
    Content,
    Status,
}

#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub(crate) id: Id,
    pub(crate) role: Role,
    /// Whole, also when what is drawn is cut.
    pub(crate) name: String,
    pub(crate) help: String,
    pub(crate) rect: Rect,
    pub(crate) enabled: bool,
    /// What pressing it presses, and what has the keyboard when it does.
    pub(crate) target: Option<Target>,
    /// What opens and closes, and whether it is open.
    pub(crate) opens: Option<(Target, bool)>,
    pub(crate) on: Option<bool>,
    pub(crate) selected: Option<bool>,
    parent: Option<usize>,
    children: Vec<usize>,
}

impl Node {
    pub(crate) fn new(id: Id, role: Role, name: impl Into<String>, rect: Rect) -> Self {
        Self {
            id,
            role,
            name: name.into(),
            help: String::new(),
            rect,
            enabled: true,
            target: None,
            opens: None,
            on: None,
            selected: None,
            parent: None,
            children: Vec::new(),
        }
    }

    /// Whether the keyboard can go there.
    pub(crate) fn focusable(&self) -> bool {
        self.enabled && self.target.is_some()
    }
}

/// How the content stands.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct View {
    pub(crate) scroll: f32,
    pub(crate) max_scroll: f32,
    /// Where the content is in sight.
    pub(crate) viewport: Rect,
    /// Where the keyboard is.
    pub(crate) focus: Option<Target>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    Parent,
    Next,
    Previous,
    First,
    Last,
}

#[derive(Default)]
pub(crate) struct Tree {
    nodes: Vec<Node>,
    places: HashMap<Id, usize>,
    top: Vec<usize>,
    pub(crate) view: View,
}

impl Tree {
    pub(crate) fn add(&mut self, parent: Option<usize>, mut node: Node) -> usize {
        let place = self.nodes.len();
        node.parent = parent;
        self.places.insert(node.id, place);
        self.nodes.push(node);
        match parent {
            Some(parent) => self.nodes[parent].children.push(place),
            None => self.top.push(place),
        }
        place
    }

    pub(crate) fn change(&mut self, place: usize, change: impl FnOnce(&mut Node)) {
        change(&mut self.nodes[place]);
    }

    pub(crate) fn get(&self, id: Id) -> Option<&Node> {
        self.nodes.get(*self.places.get(&id)?)
    }

    #[cfg(test)]
    pub(crate) fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    fn ids(&self, places: &[usize]) -> Vec<Id> {
        places.iter().map(|&place| self.nodes[place].id).collect()
    }

    /// Of the window itself when `id` is `None`.
    pub(crate) fn children(&self, id: Option<Id>) -> Vec<Id> {
        match id {
            None => self.ids(&self.top),
            Some(id) => self
                .get(id)
                .map_or_else(Vec::new, |node| self.ids(&node.children)),
        }
    }

    pub(crate) fn parent(&self, id: Id) -> Option<Id> {
        Some(self.nodes[self.get(id)?.parent?].id)
    }

    /// `None` where there is nothing, and above the first ones, where the window itself is.
    pub(crate) fn go(&self, from: Option<Id>, way: Way) -> Option<Id> {
        let node = match from {
            None => None,
            Some(id) => Some(self.get(id)?),
        };
        let inside = node.map_or(&self.top, |node| &node.children);
        let place = match (way, node) {
            (Way::First, _) => *inside.first()?,
            (Way::Last, _) => *inside.last()?,
            (_, None) => return None,
            (Way::Parent, Some(node)) => node.parent?,
            (Way::Next | Way::Previous, Some(node)) => {
                let around = node
                    .parent
                    .map_or(&self.top, |parent| &self.nodes[parent].children);
                let own = self.places.get(&node.id)?;
                let at = around.iter().position(|place| place == own)?;
                let other = if way == Way::Next {
                    at + 1
                } else {
                    at.checked_sub(1)?
                };
                *around.get(other)?
            }
        };
        Some(self.nodes[place].id)
    }

    /// Whether it is in the part that scrolls.
    pub(crate) fn scrolls(&self, id: Id) -> bool {
        let mut at = self.parent(id);
        while let Some(id) = at {
            if id.kind == Kind::Content {
                return true;
            }
            at = self.parent(id);
        }
        false
    }

    /// Where it is now: only the part in sight, which may be nothing.
    pub(crate) fn seen(&self, id: Id) -> Option<Rect> {
        let node = self.get(id)?;
        if !self.scrolls(id) {
            return Some(node.rect).filter(|rect| rect.width() > 0.0 && rect.height() > 0.0);
        }
        let (rect, view) = (node.rect.down(-self.view.scroll), self.view.viewport);
        let seen = Rect::new(
            rect.left.max(view.left),
            rect.top.max(view.top),
            rect.right.min(view.right),
            rect.bottom.min(view.bottom),
        );
        (seen.right > seen.left && seen.bottom > seen.top).then_some(seen)
    }

    /// The innermost element there.
    pub(crate) fn hit(&self, point: Point) -> Option<Id> {
        let mut found = None;
        let mut inside = &self.top;
        while let Some(&place) = inside.iter().rev().find(|&&place| {
            let seen = self.seen(self.nodes[place].id);
            seen.is_some_and(|rect| rect.contains(point))
        }) {
            found = Some(self.nodes[place].id);
            inside = &self.nodes[place].children;
        }
        found
    }

    /// The element that has the keyboard.
    pub(crate) fn focus(&self) -> Option<Id> {
        let focus = self.view.focus?;
        let mut nodes = self.nodes.iter();
        let node = nodes.find(|node| node.target == Some(focus) && node.enabled)?;
        Some(node.id)
    }

    /// The scroll that shows it whole, or its top when it is too tall.
    pub(crate) fn scroll_to(&self, id: Id) -> Option<f32> {
        let node = self.get(id).filter(|_| self.scrolls(id))?;
        let (rect, view) = (node.rect.down(-self.view.scroll), self.view.viewport);
        let below = (rect.bottom - view.bottom).max(0.0);
        let above = (view.top - (rect.top - below)).max(0.0);
        let scroll = self.view.scroll + below - above;
        Some(scroll.clamp(0.0, self.view.max_scroll))
    }

    /// The options of the group `id` that are chosen.
    pub(crate) fn chosen(&self, id: Id) -> Vec<Id> {
        let mut inside = self.children(Some(id));
        inside.retain(|id| {
            self.get(*id)
                .is_some_and(|node| node.selected == Some(true))
        });
        inside
    }
}

/// What a reader is told.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Event {
    /// Other elements are in this one, or in the window.
    Inside(Option<Id>),
    Selected(Id),
    /// How it was.
    Name(Id, String),
    Enabled(Id, bool),
    Open(Id, bool),
    On(Id, bool),
    Focus(Id),
    /// Said aloud as soon as there is silence.
    Say(String),
}

/// What changed, except for where the keyboard is.
pub(crate) fn changes(old: &Tree, new: &Tree) -> Vec<Event> {
    let mut events = Vec::new();
    if old.children(None) != new.children(None) {
        events.push(Event::Inside(None));
    }
    for node in &new.nodes {
        let id = node.id;
        let Some(before) = old.get(id) else {
            continue;
        };
        if old.ids(&before.children) != new.ids(&node.children) {
            events.push(Event::Inside(Some(id)));
        }
        // What is off is not told, such as the count of a check that goes on.
        if before.name != node.name && node.enabled {
            events.push(Event::Name(id, before.name.clone()));
        }
        if before.enabled != node.enabled {
            events.push(Event::Enabled(id, before.enabled));
        }
        match (before.opens, node.opens) {
            (Some((_, was)), Some((_, is))) if was != is => events.push(Event::Open(id, was)),
            _ => {}
        }
        match (before.on, node.on) {
            (Some(was), Some(is)) if was != is => events.push(Event::On(id, was)),
            _ => {}
        }
        if before.selected == Some(false) && node.selected == Some(true) {
            events.push(Event::Selected(id));
        }
    }
    events
}

/// Finds the lines that were drawn for each text of a card, in the order they were laid out.
pub(crate) struct Lines<'a> {
    pieces: std::slice::Iter<'a, TextPiece>,
    /// Of the card.
    top: f32,
}

/// The characters of a line that was cut, with the sign that says so.
const CUT: usize = 513;

impl<'a> Lines<'a> {
    pub(crate) fn new(pieces: &'a [TextPiece], top: f32) -> Self {
        Self {
            pieces: pieces.iter(),
            top,
        }
    }

    /// A text that has one line, even when it is empty.
    pub(crate) fn one(&mut self) -> Option<Rect> {
        Some(self.pieces.next()?.rect.down(self.top))
    }

    /// Around the lines of `text`; `None` when it has none.
    pub(crate) fn whole(&mut self, text: &str) -> Option<Rect> {
        let count = |text: &str| text.chars().filter(|ch| !ch.is_whitespace()).count();
        let mut left = count(text);
        let mut around: Option<Rect> = None;
        while left > 0 {
            let piece = self.pieces.next()?;
            let rect = piece.rect.down(self.top);
            around = Some(around.map_or(rect, |all| Rect {
                bottom: rect.bottom,
                ..all
            }));
            if piece.text.ends_with('…') && piece.text.chars().count() == CUT {
                break;
            }
            left = left.saturating_sub(count(&piece.text));
        }
        around
    }

    pub(crate) fn is_over(&self) -> bool {
        self.pieces.as_slice().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(kind: Kind, index: u32) -> Id {
        Id {
            kind,
            page: 0,
            card: 0,
            index,
        }
    }

    /// A bar of 20, then two cards of 100 and 30, each with a text, seen through 60.
    fn tree() -> Tree {
        let mut tree = Tree::default();
        let bar = Rect::new(0.0, 0.0, 200.0, 20.0);
        tree.add(None, Node::new(id(Kind::Tabs, 0), Role::Tabs, "", bar));
        let viewport = Rect::new(0.0, 20.0, 200.0, 80.0);
        let content = Node::new(id(Kind::Content, 0), Role::Content, "", viewport);
        let content = tree.add(None, content);
        for (index, top, bottom) in [(0, 20.0, 120.0), (1, 130.0, 160.0)] {
            let rect = Rect::new(10.0, top, 190.0, bottom);
            let card = Node::new(id(Kind::Block, index), Role::Group, "", rect);
            let card = tree.add(Some(content), card);
            let text = Node::new(id(Kind::Text, index), Role::Text, "", rect.inset(5.0, 5.0));
            tree.add(Some(card), text);
        }
        tree.view = View {
            max_scroll: 80.0,
            viewport,
            ..View::default()
        };
        tree
    }

    #[test]
    fn every_element_is_reached_and_knows_the_way_back() {
        let tree = tree();
        let mut reached = 0;
        let mut waiting = vec![None];
        while let Some(from) = waiting.pop() {
            let inside = tree.children(from);
            assert_eq!(tree.go(from, Way::First), inside.first().copied());
            assert_eq!(tree.go(from, Way::Last), inside.last().copied());
            for (index, &id) in inside.iter().enumerate() {
                assert_eq!(tree.go(Some(id), Way::Parent), from);
                assert_eq!(tree.go(Some(id), Way::Next), inside.get(index + 1).copied());
                let before = index.checked_sub(1).map(|index| inside[index]);
                assert_eq!(tree.go(Some(id), Way::Previous), before);
                waiting.push(Some(id));
                reached += 1;
            }
        }
        assert_eq!(reached, tree.nodes().len());
        assert_eq!(tree.go(Some(id(Kind::Footer, 9)), Way::Next), None);
    }

    #[test]
    fn what_scrolls_is_where_it_is_seen() {
        let mut tree = tree();
        let [first, second] = [0, 1].map(|index| id(Kind::Block, index));
        assert_eq!(tree.seen(first), Some(Rect::new(10.0, 20.0, 190.0, 80.0)));
        assert_eq!(tree.seen(second), None);
        let at = |tree: &Tree, y| tree.hit(Point { x: 50.0, y });
        assert_eq!(at(&tree, 10.0), Some(id(Kind::Tabs, 0)));
        assert_eq!(at(&tree, 40.0), Some(id(Kind::Text, 0)));
        assert_eq!(at(&tree, 90.0), None);

        assert_eq!(tree.scroll_to(second), Some(80.0));
        tree.view.scroll = 80.0;
        assert_eq!(tree.seen(second), Some(Rect::new(10.0, 50.0, 190.0, 80.0)));
        assert_eq!(at(&tree, 60.0), Some(id(Kind::Text, 1)));
        // Too tall: from its top.
        assert_eq!(tree.scroll_to(first), Some(0.0));
        assert_eq!(tree.scroll_to(id(Kind::Tabs, 0)), None);
    }

    #[test]
    fn only_what_changed_is_told() {
        let (old, mut new) = (tree(), tree());
        assert_eq!(changes(&old, &new), []);
        // Scrolling is not a change.
        new.view.scroll = 10.0;
        assert_eq!(changes(&old, &new), []);
        let card = id(Kind::Block, 0);
        let place = new.places[&card];
        new.nodes[place].name = "other".into();
        assert_eq!(changes(&old, &new), [Event::Name(card, String::new())]);
        new.nodes[place].enabled = false;
        assert_eq!(changes(&old, &new), [Event::Enabled(card, true)]);
        let text = id(Kind::Text, 7);
        new.add(
            Some(place),
            Node::new(text, Role::Text, "", Rect::default()),
        );
        assert!(changes(&old, &new).contains(&Event::Inside(Some(card))));
    }
}
