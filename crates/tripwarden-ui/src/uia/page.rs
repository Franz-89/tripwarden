//! The elements of the window: the words come from the view, whole, and the places from what was
//! laid out for them.
use super::tree::{Id, Kind, Lines, Node, Role, Tree, View};
use crate::{
    metrics::Rect,
    screen::{Block, Layout, Target, shared_reason},
    view::{
        ButtonKind, CardView, CheckState, DetailsView, GroupView, HeaderView, Labels, List,
        ListView, NoteView, PageView, ScreenView, SettingControl, SettingRow, SettingsGroup,
        StatusView,
    },
};

/// The blocks that are not cards, by where they stand, which no other block moves.
const STATUS: u32 = 1;
const HEADER: u32 = 2;
const MESSAGES: u32 = 10;
const GROUPS: u32 = 20;
const NOTES: u32 = 100;
/// More texts than one of those blocks has.
const TEXTS: u32 = 1000;

/// A label and what it belongs to, as one thing to read.
pub(super) fn row(label: &str, value: &str) -> String {
    match (label.is_empty(), value.is_empty()) {
        (false, false) if label.ends_with(':') => format!("{label} {value}"),
        (false, false) => format!("{label}: {value}"),
        _ => format!("{label}{value}"),
    }
}

pub(super) fn around(a: Option<Rect>, b: Option<Rect>) -> Option<Rect> {
    match (a, b) {
        (Some(a), Some(b)) => Some(Rect {
            left: a.left.min(b.left),
            top: a.top.min(b.top),
            right: a.right.max(b.right),
            bottom: a.bottom.max(b.bottom),
        }),
        (a, b) => a.or(b),
    }
}

/// `view` is what `layout` was made from.
pub(crate) fn page(view: &ScreenView, layout: &Layout, labels: &Labels) -> Tree {
    let page = view.page.page() as u8;
    let mut tree = Tree::default();
    tree.view = View {
        max_scroll: layout.max_scroll,
        viewport: layout.viewport,
        ..View::default()
    };
    bar(&mut tree, view, layout, labels);
    let title = match &view.page {
        PageView::Settings(view) => view.header.title.as_str(),
        PageView::Ignored(header, _) => header.title.as_str(),
        _ => {
            let tab = layout.selected_tab.and_then(|index| view.tabs.get(index));
            tab.map_or("", |tab| tab.label.as_str())
        }
    };
    let id = Id {
        kind: Kind::Content,
        page,
        card: 0,
        index: 0,
    };
    let content = Node::new(id, Role::Content, title, layout.viewport);
    let content = tree.add(None, content);
    let mut builder = Builder {
        tree,
        page,
        content,
        blocks: layout.blocks.iter(),
    };
    // Fewer blocks than there should be are there only after an error, until the next layout.
    let _ = builder.blocks(&view.page);

    let id = Id {
        kind: Kind::Footer,
        page: 0,
        card: 0,
        index: 0,
    };
    let footer = Node::new(id, Role::Status, view.footer.as_str(), layout.footer);
    builder.tree.add(None, footer);
    builder.tree
}

/// The tabs and the gear, the same on every page.
fn bar(tree: &mut Tree, view: &ScreenView, layout: &Layout, labels: &Labels) {
    let id = |kind, index| Id {
        kind,
        page: 0,
        card: 0,
        index,
    };
    let tabs = Node::new(id(Kind::Tabs, 0), Role::Tabs, labels.app, layout.capsule);
    let tabs = tree.add(None, tabs);
    for (index, (tab, piece)) in view.tabs.iter().zip(&layout.tabs).enumerate() {
        let name = match &tab.badge {
            Some(badge) => format!("{} {}", tab.label, badge.count),
            None => tab.label.clone(),
        };
        let mut node = Node::new(id(Kind::Tab, index as u32), Role::Tab, name, piece.rect);
        node.target = Some(Target::Tab(tab.page));
        node.selected = Some(layout.selected_tab == Some(index));
        tree.add(Some(tabs), node);
    }
    let mut gear = Node::new(
        id(Kind::Settings, 0),
        Role::Button,
        labels.settings,
        layout.gear,
    );
    gear.target = Some(Target::Settings);
    tree.add(None, gear);
}

struct Builder<'a> {
    tree: Tree,
    page: u8,
    content: usize,
    blocks: std::slice::Iter<'a, Block>,
}

/// One block while its elements are made.
struct Open<'a> {
    block: &'a Block,
    lines: Lines<'a>,
    parent: usize,
    card: u64,
    /// The number of its next text.
    text: u32,
}

impl Open<'_> {
    fn end(self) {
        debug_assert!(self.lines.is_over(), "lines that belong to no text");
    }
}

impl<'a> Builder<'a> {
    fn blocks(&mut self, view: &PageView) -> Option<()> {
        match view {
            PageView::Findings(view) => {
                self.status(&view.status)?;
                self.list(&view.list, List::Findings)?;
                for (group, target, list) in [
                    (&view.informative, Target::Group, List::Informative),
                    (&view.closed, Target::Closed, List::Closed),
                ] {
                    let Some(group) = group else {
                        continue;
                    };
                    self.group(group, target)?;
                    if let Some(open) = &group.open {
                        self.list(open, list)?;
                    }
                }
            }
            PageView::History(list) => self.list(list, List::History)?,
            PageView::Quarantine(list) => self.list(list, List::Quarantine)?,
            PageView::Ignored(header, list) => {
                self.header(header)?;
                self.list(list, List::Ignored)?;
            }
            PageView::Settings(view) => {
                self.header(&view.header)?;
                for (index, group) in view.groups.iter().enumerate() {
                    self.settings(group, GROUPS + index as u32)?;
                }
                for (index, note) in view.notes.iter().enumerate() {
                    self.note(note, NOTES + index as u32)?;
                }
            }
        }
        Some(())
    }

    /// The next block, whose elements go in the page itself.
    fn bare(&mut self, place: u32) -> Option<Open<'a>> {
        let block = self.blocks.next()?;
        Some(Open {
            block,
            lines: Lines::new(&block.texts, block.top),
            parent: self.content,
            card: 0,
            text: place * TEXTS,
        })
    }

    /// The next block, with an element around what is in it.
    fn card(&mut self, card: u64, place: u32, name: String) -> Option<Open<'a>> {
        let open = self.bare(place)?;
        let id = self.id(Kind::Block, card, place);
        let rect = open.block.rect.down(open.block.top);
        let node = Node::new(id, Role::Group, name, rect);
        let parent = self.tree.add(Some(self.content), node);
        Some(Open {
            parent,
            card,
            ..open
        })
    }

    fn id(&self, kind: Kind, card: u64, index: u32) -> Id {
        Id {
            kind,
            page: self.page,
            card,
            index,
        }
    }

    fn text(&mut self, open: &mut Open<'_>, name: impl Into<String>, rect: Option<Rect>) {
        let id = self.id(Kind::Text, open.card, open.text);
        open.text += 1;
        let name = name.into();
        if !name.is_empty() {
            let node = Node::new(id, Role::Text, name, rect.unwrap_or_default());
            self.tree.add(Some(open.parent), node);
        }
    }

    fn line(&mut self, open: &mut Open<'_>, text: &str) {
        let rect = open.lines.one();
        self.text(open, text, rect);
    }

    fn paragraph(&mut self, open: &mut Open<'_>, text: &str) {
        let rect = open.lines.whole(text);
        self.text(open, text, rect);
    }

    fn row(&mut self, open: &mut Open<'_>, label: &str, value: &str) {
        let rect = around(open.lines.one(), open.lines.whole(value));
        self.text(open, row(label, value), rect);
    }

    /// The control of `open` that was drawn for `target`, to be completed and added.
    fn control(&self, open: &Open<'_>, role: Role, target: Target, index: u32, name: &str) -> Node {
        let mut pieces = open.block.controls.iter();
        let piece = pieces.find(|piece| piece.target == target);
        let rect = piece.map(|piece| piece.rect.down(open.block.top));
        let id = self.id(Kind::Control, open.card, index);
        let mut node = Node::new(id, role, name, rect.unwrap_or_default());
        node.target = Some(target);
        node.enabled = piece.is_some_and(|piece| piece.enabled);
        node
    }

    fn status(&mut self, view: &StatusView) -> Option<()> {
        let mut open = self.card(0, STATUS, view.headline.clone())?;
        self.line(&mut open, &view.headline);
        for note in &view.notes {
            self.paragraph(&mut open, note);
        }
        let mut check = self.control(&open, Role::Button, Target::Check, 1, &view.check.label);
        let mut stop = None;
        match &view.check.state {
            CheckState::Unavailable { reason } => {
                self.paragraph(&mut open, reason);
                check.help = reason.clone();
            }
            CheckState::Running { stop: label, .. } => stop = label.as_deref(),
            CheckState::Ready | CheckState::Wait => {}
        }
        self.tree.add(Some(open.parent), check);
        if let Some(label) = stop {
            let stop = self.control(&open, Role::Button, Target::StopCheck, 2, label);
            self.tree.add(Some(open.parent), stop);
        }
        open.end();
        Some(())
    }

    fn list(&mut self, view: &ListView, list: List) -> Option<()> {
        let place = MESSAGES + list as u32;
        if let Some(note) = &view.note {
            let mut open = self.bare(place)?;
            self.paragraph(&mut open, note);
            open.end();
        }
        for card in &view.cards {
            self.finding(card)?;
        }
        if let Some(more) = &view.more {
            let open = self.bare(place)?;
            let target = Target::More(list);
            let node = self.control(&open, Role::Button, target, place, &more.label);
            self.tree.add(Some(open.parent), node);
            open.end();
        }
        Some(())
    }

    fn group(&mut self, view: &GroupView, target: Target) -> Option<()> {
        let mut open = self.bare(0)?;
        let place = if target == Target::Closed { 4 } else { 3 };
        let name = format!("{} {}", view.title, view.count);
        let rect = open.block.rect.down(open.block.top);
        let id = self.id(Kind::Control, 0, place);
        let mut node = Node::new(id, Role::Button, name, rect);
        node.target = Some(target);
        node.opens = Some((target, view.open.is_some()));
        self.tree.add(Some(open.parent), node);
        // Its name says both.
        let _ = (open.lines.one(), open.lines.one());
        open.end();
        Some(())
    }

    fn header(&mut self, view: &HeaderView) -> Option<()> {
        let mut open = self.bare(HEADER)?;
        let back = self.control(&open, Role::Button, Target::Back, HEADER, &view.back);
        self.tree.add(Some(open.parent), back);
        self.line(&mut open, &view.title);
        open.end();
        Some(())
    }

    fn finding(&mut self, view: &CardView) -> Option<()> {
        let name = match (view.title.is_empty(), view.summary.is_empty()) {
            (false, false) => format!("{}. {}", view.title, view.summary),
            _ => format!("{}{}", view.title, view.summary),
        };
        let mut open = self.card(view.id, 0, name)?;
        let target = Target::Details(view.id);
        let details = |kind| kind == ButtonKind::Details;
        let opens = view
            .buttons
            .iter()
            .any(|button| details(button.kind) && button.off.is_none())
            .then_some((target, view.details.is_some()));
        self.tree.change(open.parent, |card| card.opens = opens);

        self.line(&mut open, &view.title);
        self.line(&mut open, &view.when);
        if let Some(path) = &view.path {
            self.paragraph(&mut open, path);
        }
        self.paragraph(&mut open, &view.summary);
        for button in &view.buttons {
            // Numbers of their own, whatever number the button has.
            let (target, index) = if details(button.kind) {
                (target, 0)
            } else {
                let (card, button) = (view.id, button.id);
                (Target::Button { card, button }, button.saturating_add(1))
            };
            let mut node = self.control(&open, Role::Button, target, index, &button.label);
            node.help = button.off.clone().unwrap_or_default();
            node.opens = opens.filter(|_| details(button.kind));
            self.tree.add(Some(open.parent), node);
        }
        let mut said: Vec<&str> = Vec::new();
        for reason in view
            .buttons
            .iter()
            .filter_map(|button| button.off.as_deref())
        {
            if !said.contains(&reason) {
                self.paragraph(&mut open, reason);
                said.push(reason);
            }
        }
        if let Some(details) = &view.details {
            self.details(&mut open, details);
        }
        open.end();
        Some(())
    }

    fn details(&mut self, open: &mut Open<'_>, view: &DetailsView) {
        if !view.timeline.is_empty() {
            self.line(open, &view.timeline_title);
            for moment in &view.timeline {
                self.row(open, &moment.time, &moment.text);
            }
        }
        for section in &view.sections {
            self.line(open, &section.title);
            for row in &section.rows {
                self.row(open, &row.label, &row.value);
            }
        }
    }

    fn settings(&mut self, view: &SettingsGroup, place: u32) -> Option<()> {
        let mut open = self.card(0, place, view.title.clone())?;
        self.line(&mut open, &view.title);
        let shared = shared_reason(view);
        if let Some(reason) = shared {
            self.paragraph(&mut open, reason);
        }
        for row in &view.rows {
            self.line(&mut open, &row.title);
            self.paragraph(&mut open, &row.description);
            if let Some(reason) = row.off.as_deref()
                && shared != Some(reason)
            {
                self.paragraph(&mut open, reason);
            }
            self.setting(&open, row);
        }
        open.end();
        Some(())
    }

    fn setting(&mut self, open: &Open<'_>, row: &SettingRow) {
        let help = match &row.off {
            Some(reason) => format!("{} {reason}", row.description),
            None => row.description.clone(),
        };
        let node = match &row.control {
            SettingControl::Switch { setting, on } => {
                let target = Target::Switch(*setting);
                let index = 100 + *setting as u32;
                let mut node = self.control(open, Role::Switch, target, index, &row.title);
                node.help = help;
                node.on = Some(*on);
                node
            }
            SettingControl::Link { page, label } => {
                let target = Target::Link(*page);
                let index = 200 + *page as u32;
                let mut node = self.control(open, Role::Button, target, index, label);
                node.help = format!("{}. {help}", row.title);
                node
            }
            SettingControl::Choice {
                setting,
                options,
                selected,
            } => {
                let id = self.id(Kind::Choice, 0, *setting as u32);
                let mut choice = Node::new(id, Role::Group, row.title.as_str(), Rect::default());
                choice.help = help;
                choice.enabled = row.off.is_none();
                let options: Vec<_> = (0..)
                    .zip(options)
                    .map(|(option, label)| {
                        let setting = *setting;
                        let index = 1000 + 100 * setting as u32 + option as u32;
                        let target = Target::Choice { setting, option };
                        let mut node = self.control(open, Role::Option, target, index, label);
                        node.selected = Some(option == *selected);
                        node
                    })
                    .collect();
                let rects = options.iter().map(|option| Some(option.rect));
                choice.rect = rects.fold(None, around).unwrap_or_default();
                let choice = self.tree.add(Some(open.parent), choice);
                for option in options {
                    self.tree.add(Some(choice), option);
                }
                return;
            }
        };
        self.tree.add(Some(open.parent), node);
    }

    fn note(&mut self, view: &NoteView, place: u32) -> Option<()> {
        let mut open = self.card(0, place, view.title.clone())?;
        self.line(&mut open, &view.title);
        for text in &view.paragraphs {
            self.paragraph(&mut open, text);
        }
        open.end();
        Some(())
    }
}

/// What is said aloud when the state of the PC, or of its check, becomes another one. `None` when
/// only the count of a check moved on.
pub(crate) fn news(old: &StatusView, new: &StatusView) -> Option<String> {
    let state = |view: &StatusView| match &view.check.state {
        CheckState::Ready => (0, false),
        // Its end was asked for, or it belongs to somebody else.
        CheckState::Running { stop, .. } => (1, stop.is_some()),
        CheckState::Wait => (2, false),
        CheckState::Unavailable { .. } => (3, false),
    };
    let mut said = Vec::new();
    if old.headline != new.headline {
        said.push(new.headline.as_str());
    }
    if state(old) != state(new) {
        // Among them how the last check ended.
        let notes = new.notes.iter().filter(|note| !old.notes.contains(note));
        said.extend(notes.map(String::as_str));
        match &new.check.state {
            CheckState::Unavailable { reason } => said.push(reason),
            CheckState::Ready if !said.is_empty() => {}
            _ => said.push(&new.check.label),
        }
    }
    (!said.is_empty()).then(|| super::sentences(said))
}
