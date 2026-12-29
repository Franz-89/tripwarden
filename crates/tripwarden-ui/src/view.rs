//! What the window shows. These plain values stand in for `tripwarden-view`: every string is
//! final, already cleaned and in the user's language. The drawing decides nothing.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Review,
    High,
}

/// How something stands, as a dot shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Good,
    Attention,
    Bad,
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
pub enum List {
    Findings,
    Informative,
    History,
    Quarantine,
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    Theme,
    Language,
    ObserveOnly,
    YaraRules,
    HashLists,
    ScriptLogging,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScreenView {
    pub tabs: Vec<TabView>,
    pub page: PageView,
    pub footer: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TabView {
    pub page: Page,
    pub label: String,
    pub badge: Option<BadgeView>,
}

/// How many findings wait for the user, and the worst level among them.
#[derive(Clone, Debug, PartialEq)]
pub struct BadgeView {
    pub count: String,
    pub level: Level,
}

#[derive(Clone, Debug, PartialEq)]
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
        let (first, second) = match self {
            Self::Findings(view) => {
                let group = view.informative.as_ref();
                (
                    Some(&view.list),
                    group.and_then(|group| group.open.as_ref()),
                )
            }
            Self::History(list) | Self::Quarantine(list) | Self::Ignored(_, list) => {
                (Some(list), None)
            }
            Self::Settings(_) => (None, None),
        };
        first.into_iter().chain(second).flat_map(|list| &list.cards)
    }
}

/// The top of a page that is not a tab.
#[derive(Clone, Debug, PartialEq)]
pub struct HeaderView {
    /// The button that goes back.
    pub back: String,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FindingsView {
    pub status: StatusView,
    /// High and to review.
    pub list: ListView,
    pub informative: Option<GroupView>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListView {
    /// A sentence above the cards, or in their place: nothing here, still reading.
    pub note: Option<String>,
    pub cards: Vec<CardView>,
    /// The button after the last card, while the list goes on.
    pub more: Option<MoreView>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MoreView {
    pub label: String,
    /// The next cards were asked for and have not arrived.
    pub waiting: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StatusView {
    pub tone: Tone,
    pub headline: String,
    pub notes: Vec<String>,
    pub check: CheckView,
}

/// The button that starts a check of the whole PC.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckView {
    pub label: String,
    pub state: CheckState,
}

#[derive(Clone, Debug, PartialEq)]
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
pub enum Mark {
    /// The title says the level too, in its colour.
    Level(Level),
    Tone(Tone),
}

/// A finding, something done, a file in quarantine or an ignored item.
#[derive(Clone, Debug, PartialEq)]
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
pub enum ButtonKind {
    Plain,
    /// The suggested choice, drawn with the accent colour.
    Main,
    /// Opens and closes the card.
    Details,
}

#[derive(Clone, Debug, PartialEq)]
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
pub struct DetailsView {
    pub timeline_title: String,
    pub timeline: Vec<MomentView>,
    pub sections: Vec<SectionView>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MomentView {
    /// Empty when unknown.
    pub time: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SectionView {
    pub title: String,
    pub rows: Vec<RowView>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RowView {
    pub label: String,
    pub value: String,
}

/// The informative findings, kept apart so that they do not alarm.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupView {
    pub title: String,
    pub count: String,
    /// The cards, when the group is open.
    pub open: Option<ListView>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettingsView {
    pub header: HeaderView,
    pub groups: Vec<SettingsGroup>,
    /// Cards that only tell: the limits, the version.
    pub notes: Vec<NoteView>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettingsGroup {
    pub title: String,
    pub rows: Vec<SettingRow>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettingRow {
    pub title: String,
    pub description: String,
    pub control: SettingControl,
    /// Why the setting cannot be changed now, when it cannot.
    pub off: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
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
pub struct NoteView {
    pub title: String,
    pub paragraphs: Vec<String>,
}
