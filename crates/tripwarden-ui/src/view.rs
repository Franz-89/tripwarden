//! What the screen shows. These plain values stand in for `tripwarden-view`: every string is
//! final, already cleaned and in the user's language. The drawing decides nothing.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Review,
    High,
}

/// The state of the protection, as the dot of the status card shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Good,
    Attention,
    Bad,
    Off,
}

#[derive(Clone, Debug)]
pub struct ScreenView {
    pub tabs: Vec<TabView>,
    pub selected_tab: usize,
    pub status: StatusView,
    /// Said in place of the open findings when there are none.
    pub empty: Option<String>,
    /// High and to review, in the order to show them.
    pub findings: Vec<FindingView>,
    pub informative: Option<GroupView>,
    pub footer: String,
}

#[derive(Clone, Debug)]
pub struct TabView {
    pub label: String,
    pub badge: Option<BadgeView>,
}

/// How many findings wait for the user, and the worst level among them.
#[derive(Clone, Debug)]
pub struct BadgeView {
    pub count: String,
    pub level: Level,
}

#[derive(Clone, Debug)]
pub struct StatusView {
    pub tone: Tone,
    pub headline: String,
    pub notes: Vec<String>,
    pub check: CheckView,
}

/// The button that starts a check of the whole PC.
#[derive(Clone, Debug)]
pub struct CheckView {
    pub label: String,
    pub state: CheckState,
}

#[derive(Clone, Debug)]
pub enum CheckState {
    Ready,
    Running {
        done: u64,
        total: u64,
    },
    /// Too soon after the last check; the label says how long to wait.
    Wait,
    Unavailable {
        reason: String,
    },
}

#[derive(Clone, Debug)]
pub struct FindingView {
    pub id: u64,
    pub level: Level,
    /// The level in words.
    pub title: String,
    pub when: String,
    pub summary: String,
    pub buttons: Vec<ButtonView>,
    /// Present while the card is open.
    pub details: Option<DetailsView>,
}

#[derive(Clone, Debug)]
pub struct ButtonView {
    pub label: String,
    /// The suggested choice, drawn with the accent colour.
    pub main: bool,
    /// Why the button is off, when it is.
    pub off: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DetailsView {
    pub timeline_title: String,
    pub timeline: Vec<MomentView>,
    pub sections: Vec<SectionView>,
}

#[derive(Clone, Debug)]
pub struct MomentView {
    /// Empty when unknown.
    pub time: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct SectionView {
    pub title: String,
    pub rows: Vec<RowView>,
}

#[derive(Clone, Debug)]
pub struct RowView {
    pub label: String,
    pub value: String,
}

/// The informative findings, kept apart so that they do not alarm.
#[derive(Clone, Debug)]
pub struct GroupView {
    pub title: String,
    pub count: String,
    /// The cards, when the group is open.
    pub open: Option<Vec<FindingView>>,
}
