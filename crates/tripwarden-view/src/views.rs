//! What the window shows: every string is final, already cleaned and in the user's language. The
//! drawing decides nothing.

use tripwarden_core::Level;

/// How something stands, as a dot shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum Tone {
    Good,
    /// Something is left to look at, or is not known.
    Attention,
    Bad,
    /// Nothing is being watched, or it is over. Never of the outcome of a decision.
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum Page {
    Findings,
    History,
    Quarantine,
    Settings,
    /// What the user asked not to be told about again; opened from the settings.
    Ignored,
}

/// A list that can be longer than what was read so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum List {
    Findings,
    Informative,
    /// The findings that are over.
    Closed,
    History,
    Quarantine,
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum Setting {
    Theme,
    Language,
    ObserveOnly,
    YaraRules,
    HashLists,
    ScriptLogging,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ScreenView {
    pub tabs: Vec<TabView>,
    pub page: PageView,
    pub footer: String,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct TabView {
    pub page: Page,
    pub label: String,
    pub badge: Option<BadgeView>,
}

/// How many findings wait for the user, and the worst level among them.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct BadgeView {
    pub count: String,
    pub level: Level,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
// One is there at a time: a box would only be in the way of who draws it.
#[allow(clippy::large_enum_variant)]
pub enum PageView {
    Findings(FindingsView),
    History(ListView),
    Quarantine(ListView),
    Settings(SettingsView),
    Ignored(HeaderView, ListView),
}

impl PageView {
    pub fn page(&self) -> Page {
        match self {
            Self::Findings(_) => Page::Findings,
            Self::History(_) => Page::History,
            Self::Quarantine(_) => Page::Quarantine,
            Self::Settings(_) => Page::Settings,
            Self::Ignored(..) => Page::Ignored,
        }
    }

    /// The cards that can be opened, in the order shown.
    pub fn cards(&self) -> impl Iterator<Item = &CardView> {
        fn open(group: &Option<GroupView>) -> Option<&ListView> {
            group.as_ref().and_then(|group| group.open.as_ref())
        }
        let lists = match self {
            Self::Findings(view) => [
                Some(&view.list),
                open(&view.informative),
                open(&view.closed),
            ],
            Self::History(list) | Self::Quarantine(list) | Self::Ignored(_, list) => {
                [Some(list), None, None]
            }
            Self::Settings(_) => [None; 3],
        };
        lists.into_iter().flatten().flat_map(|list| &list.cards)
    }
}

/// The top of a page that is not a tab.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct HeaderView {
    /// The button that goes back.
    pub back: String,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct FindingsView {
    pub status: StatusView,
    /// The high risks and those worth checking, open or set aside by the service for lack of
    /// room: nobody has decided about either.
    ///
    /// The first reading puts the high risks first, then the newest; until it is over the cards
    /// can change place. After it nothing moves by itself: a change shows in the card where it
    /// is, a new high risk goes on top and a new finding to check at the bottom. A card that
    /// becomes a high risk goes on top too, unless it is open. A finding that closes stays,
    /// without decisions, until the user comes back to the page.
    pub list: ListView,
    pub informative: Option<GroupView>,
    /// Those that are over.
    pub closed: Option<GroupView>,
}

#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ListView {
    /// A sentence above the cards, or in their place: nothing here, still reading.
    pub note: Option<String>,
    pub cards: Vec<CardView>,
    /// The button after the last card, while the list goes on.
    pub more: Option<MoreView>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct MoreView {
    pub label: String,
    /// The next cards were asked for and have not arrived.
    pub waiting: bool,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct StatusView {
    pub tone: Tone,
    pub headline: String,
    pub notes: Vec<String>,
    pub check: CheckView,
}

/// The button that starts a check of the whole PC.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct CheckView {
    pub label: String,
    pub state: CheckState,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum CheckState {
    Ready,
    Running {
        done: u64,
        total: u64,
        /// The button that stops the check, when it is ours to stop.
        stop: Option<String>,
    },
    /// Too soon after the last check; the label says how long to wait.
    Wait,
    Unavailable {
        reason: String,
    },
}

/// What the dot of a card tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum Mark {
    /// The title says the level too, in its colour.
    Level(Level),
    Tone(Tone),
}

/// A finding, something done, a file in quarantine or an ignored item.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct CardView {
    /// Always the same for the same thing, and unique in its page.
    pub id: u64,
    pub mark: Option<Mark>,
    pub title: String,
    pub when: String,
    /// A path shown whole, on as many lines as it takes.
    pub path: Option<String>,
    pub summary: String,
    pub buttons: Vec<ButtonView>,
    /// Present while the card is open.
    pub details: Option<DetailsView>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum ButtonKind {
    Plain,
    /// The suggested choice, drawn with the accent colour.
    Main,
    /// Opens and closes the card.
    Details,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct ButtonView {
    /// Always the same for the same choice, wherever it is in the row: a click must never
    /// become another choice because the row changed.
    pub id: u32,
    pub kind: ButtonKind,
    pub label: String,
    /// Why the button is off, when it is.
    pub off: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct DetailsView {
    pub timeline_title: String,
    pub timeline: Vec<MomentView>,
    pub sections: Vec<SectionView>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct MomentView {
    /// Empty when unknown.
    pub time: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct SectionView {
    pub title: String,
    pub rows: Vec<RowView>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct RowView {
    pub label: String,
    pub value: String,
}

/// Findings kept apart: the informative ones so that they do not alarm, and those that are over.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct GroupView {
    pub title: String,
    pub count: String,
    /// The cards, when the group is open.
    pub open: Option<ListView>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct SettingsView {
    pub header: HeaderView,
    pub groups: Vec<SettingsGroup>,
    /// Cards that only tell: the limits, the version.
    pub notes: Vec<NoteView>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct SettingsGroup {
    pub title: String,
    pub rows: Vec<SettingRow>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct SettingRow {
    pub title: String,
    pub description: String,
    pub control: SettingControl,
    /// Why the setting cannot be changed now, when it cannot.
    pub off: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub enum SettingControl {
    Choice {
        setting: Setting,
        options: Vec<String>,
        selected: usize,
    },
    Switch {
        setting: Setting,
        on: bool,
    },
    /// A button that opens another page.
    Link {
        page: Page,
        label: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct NoteView {
    pub title: String,
    pub paragraphs: Vec<String>,
}

/// The look of the window, as the user chose it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Theme {
    /// As Windows is.
    #[default]
    System,
    Light,
    Dark,
}

/// What the icon shows.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct TrayView {
    pub state: Tone,
    /// At most 127 units, as many as Windows shows.
    pub tooltip: String,
}

/// The words that no [`ScreenView`] carries: the menu of the icon, the buttons of the frame, and
/// what is said when the window does not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize))]
pub struct Labels {
    pub app: &'static str,
    /// The choices of the menu: `&` stands before the letter that chooses each, in no two the
    /// same.
    pub menu_open: &'static str,
    pub menu_check: &'static str,
    pub menu_settings: &'static str,
    pub menu_close: &'static str,
    /// Under the last choice, so that nobody takes it for the end of the protection. It depends on
    /// how the service is: ask for it when the menu opens.
    pub menu_protection: &'static str,
    /// The notification for a window that Windows did not start.
    pub no_window_title: &'static str,
    pub no_window_text: &'static str,
    /// The buttons that show only a sign, for who does not see them.
    pub settings: &'static str,
    pub close: &'static str,
    pub minimize: &'static str,
    pub maximize: &'static str,
}
