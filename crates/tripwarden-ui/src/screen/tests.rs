use super::*;
use crate::{metrics::Dpi, painter::Painter, view::*};

/// Every character as wide as a wide letter: worse than any real text.
pub(crate) struct Wide;
impl Measure for Wide {
    fn width(&mut self, text: &str, _: TextStyle) -> Result<f32> {
        Ok(text.chars().count() as f32 * 9.0)
    }
}

pub(crate) fn button(id: u32, label: &str, off: Option<&str>) -> ButtonView {
    ButtonView {
        id,
        kind: ButtonKind::Plain,
        label: label.into(),
        off: off.map(Into::into),
    }
}

/// A closed card.
pub(crate) fn card(id: u64, name: &str) -> CardView {
    CardView {
        id,
        mark: Some(Mark::Level(Level::High)),
        title: "High risk".into(),
        when: "today, 18:48".into(),
        path: None,
        summary: format!("“{name}”, which is not signed, started from an unusual folder. ")
            .repeat(4),
        buttons: vec![
            button(1, "Undo everything and move to quarantine", None),
            button(
                2,
                "Remove the program that starts by itself",
                Some(ONLY_WATCHING),
            ),
            button(3, "Forget", Some(ONLY_WATCHING)),
            ButtonView {
                kind: ButtonKind::Details,
                ..button(0, "Details", None)
            },
        ],
        details: None,
    }
}

const ONLY_WATCHING: &str = "Only watching.";

pub(crate) fn details(name: &str) -> DetailsView {
    let row = |label: String, value| RowView { label, value };
    DetailsView {
        timeline_title: "What happened".into(),
        timeline: vec![
            MomentView {
                time: "18:48:04".into(),
                text: format!("{name} started."),
            },
            MomentView {
                time: String::new(),
                text: "2 more lines.".into(),
            },
        ],
        sections: vec![SectionView {
            title: "Program".into(),
            rows: vec![
                row("Path".into(), format!(r"C:\Users\user\{name}")),
                row(format!("Label {name}"), String::new()),
            ],
        }],
    }
}

fn open_card(id: u64, name: &str) -> CardView {
    CardView {
        details: Some(details(name)),
        ..card(id, name)
    }
}

fn list(cards: Vec<CardView>) -> ListView {
    ListView {
        note: Some("Everything there is.".into()),
        cards,
        more: Some(MoreView {
            label: "Show more".into(),
            waiting: false,
        }),
    }
}

fn screen(page: PageView, name: &str) -> ScreenView {
    ScreenView {
        tabs: [
            (Page::Findings, "Findings"),
            (Page::History, "History"),
            (Page::Quarantine, "Quarantine"),
        ]
        .map(|(page, label)| TabView {
            page,
            label: label.into(),
            badge: Some(BadgeView {
                count: "12".into(),
                level: Level::High,
            }),
        })
        .into(),
        page,
        footer: format!("1 to review, {name}"),
    }
}

pub(crate) fn findings(cards: Vec<CardView>) -> ScreenView {
    let page = FindingsView {
        status: StatusView {
            tone: Tone::Good,
            headline: "Everything works".into(),
            notes: Vec::new(),
            check: CheckView {
                label: "Check now".into(),
                state: CheckState::Ready,
            },
        },
        list: ListView {
            cards,
            ..ListView::default()
        },
        informative: None,
        closed: None,
    };
    screen(PageView::Findings(page), "")
}

fn findings_page(name: &str) -> FindingsView {
    FindingsView {
        status: StatusView {
            tone: Tone::Good,
            headline: "Everything works".into(),
            notes: vec![format!("Note about {name}")],
            check: CheckView {
                label: "Check now".into(),
                state: CheckState::Unavailable {
                    reason: "The service is stopped.".into(),
                },
            },
        },
        list: list(vec![open_card(1, name), card(2, name)]),
        informative: Some(GroupView {
            title: "Informative".into(),
            count: "1".into(),
            open: Some(list(vec![open_card(3, name)])),
        }),
        closed: Some(GroupView {
            title: "Closed".into(),
            count: "1".into(),
            open: Some(list(vec![card(4, name)])),
        }),
    }
}

pub(crate) fn settings(name: &str, on: bool) -> ScreenView {
    let row = |control, off: Option<&str>| SettingRow {
        title: format!("Setting {name}"),
        description: format!("What {name} does, in a line that may be longer than its place. ")
            .repeat(2),
        control,
        off: off.map(Into::into),
    };
    let switch = |setting, on| SettingControl::Switch { setting, on };
    let page = SettingsView {
        header: header(name),
        groups: vec![SettingsGroup {
            title: format!("Group {name}"),
            rows: vec![
                row(
                    SettingControl::Choice {
                        setting: Setting::Theme,
                        options: vec!["System".into(), "Light".into(), name.into()],
                        selected: 1,
                    },
                    None,
                ),
                row(switch(Setting::ObserveOnly, on), None),
                row(switch(Setting::YaraRules, true), Some("Not now.")),
                row(
                    SettingControl::Link {
                        page: Page::Ignored,
                        label: "Show".into(),
                    },
                    None,
                ),
            ],
        }],
        notes: vec![NoteView {
            title: "Limits".into(),
            paragraphs: vec![format!("It cannot see {name}."), "It is late.".into()],
        }],
    };
    screen(PageView::Settings(page), name)
}

fn header(name: &str) -> HeaderView {
    HeaderView {
        back: "Back".into(),
        title: format!("Title {name}"),
    }
}

/// Every page, with a bit of everything.
pub(crate) fn pages(name: &str) -> Vec<ScreenView> {
    let held = CardView {
        path: Some(format!(r"C:\Users\user\{name}\{name}")),
        mark: None,
        ..card(4, name)
    };
    let mut checking = findings_page(name);
    checking.status.check = CheckView {
        label: "300 of 1200".into(),
        state: CheckState::Running {
            done: 300,
            total: 1200,
            stop: Some("Stop".into()),
        },
    };
    vec![
        screen(PageView::Findings(findings_page(name)), name),
        screen(PageView::Findings(checking), name),
        screen(PageView::History(list(vec![open_card(5, name)])), name),
        screen(PageView::Quarantine(list(vec![held.clone()])), name),
        settings(name, true),
        screen(PageView::Ignored(header(name), list(vec![held])), name),
    ]
}

fn layout(view: &ScreenView, width: f32) -> Layout {
    Layout::new(view, width, 720.0, &mut Wide, None).unwrap()
}

fn names() -> [String; 4] {
    [
        "setup.exe".into(),
        "long-name-without-spaces".repeat(300),
        "è 日本 🦀 ".repeat(200),
        String::new(),
    ]
}

/// Physical pixels, as the drawing rounds them.
fn pixels(rect: Rect, dpi: Dpi) -> [i32; 4] {
    [rect.left, rect.top, rect.right, rect.bottom].map(|side| dpi.pixels(side))
}

fn assert_apart(rects: &[Rect], dpi: Dpi) {
    for (index, &a) in rects.iter().enumerate() {
        for &b in &rects[index + 1..] {
            let ([al, at, ar, ab], [bl, bt, br, bb]) = (pixels(a, dpi), pixels(b, dpi));
            let empty = al >= ar || bl >= br;
            assert!(
                empty || ar <= bl || br <= al || ab <= bt || bb <= at,
                "{a:?} overlaps {b:?} at {dpi:?}"
            );
        }
    }
}

fn assert_inside(inner: Rect, outer: Rect) {
    let inside = inner.left >= outer.left
        && inner.top >= outer.top
        && inner.right <= outer.right
        && inner.bottom <= outer.bottom;
    assert!(inside, "{inner:?} leaves {outer:?}");
}

fn contents(block: &Block) -> Vec<Rect> {
    let texts = block.texts.iter().map(|text| text.rect);
    let controls = block.controls.iter().map(|control| control.rect);
    let marks = block.dot.iter().map(|(rect, _)| *rect);
    let arrows = block.chevron.iter().map(|(rect, _)| *rect);
    texts
        .chain(controls)
        .chain(marks)
        .chain(arrows)
        .chain(block.rules.iter().copied())
        .collect()
}

fn check_geometry(layout: &Layout, dpi: Dpi) {
    let window = Rect::new(0.0, 0.0, layout.width, layout.height);
    let floating = [layout.capsule, layout.gear, layout.footer];
    assert_apart(&floating, dpi);
    for rect in floating {
        assert_inside(rect, window);
    }
    let mut tabs = Vec::new();
    for tab in &layout.tabs {
        assert_inside(tab.rect, layout.capsule);
        let badge = tab.badge.as_ref().map(|badge| badge.rect);
        let parts: Vec<_> = std::iter::once(tab.label.rect).chain(badge).collect();
        for &part in &parts {
            assert_inside(part, tab.rect);
        }
        assert_apart(&parts, dpi);
        tabs.push(tab.rect);
    }
    assert_apart(&tabs, dpi);
    assert_inside(layout.footer_text.as_ref().unwrap().rect, layout.footer);

    let places: Vec<_> = layout
        .placed(&State::default())
        .map(|(_, rect)| rect)
        .collect();
    assert_apart(&places, dpi);
    for pair in places.windows(2) {
        assert!((pair[1].top - pair[0].bottom - m::GAP).abs() < 0.01);
    }
    for block in &layout.blocks {
        assert!(block.rect.left >= m::EDGE);
        assert!(block.rect.right <= layout.width - m::EDGE);
        assert_eq!(block.rect.top, 0.0);
        let contents = contents(block);
        let margin = if block.bare { 0.0 } else { 8.0 };
        for &rect in &contents {
            assert_inside(rect, block.rect.inset(margin, 0.0));
        }
        assert_apart(&contents, dpi);
        let areas: Vec<_> = block.controls.iter().map(|control| control.area).collect();
        assert_apart(&areas, dpi);
        for control in &block.controls {
            assert_inside(control.rect, control.area);
            assert_inside(control.area, block.rect);
        }
        for &track in &block.tracks {
            assert_inside(track, block.rect);
        }
    }
}

#[test]
fn nothing_overlaps_or_leaves_its_card() {
    for name in names() {
        for view in pages(&name) {
            for width in [m::MIN_WIDTH as f32 - 16.0, m::DEFAULT_WIDTH as f32] {
                let layout = layout(&view, width);
                for dpi in [96, 120, 144, 192] {
                    check_geometry(&layout, Dpi::new(dpi));
                }
            }
        }
    }
}

#[test]
fn real_text_fits_its_place_or_ends_with_an_ellipsis() {
    for dpi in [96, 144, 192].map(Dpi::new) {
        let mut painter = Painter::new().unwrap();
        painter.resize((1, 1), dpi).unwrap();
        for name in names() {
            for mut view in pages(&name) {
                if let PageView::Findings(page) = &mut view.page {
                    // No reason right under the note, in the same column.
                    page.status.check.state = CheckState::Ready;
                }
                for width in [m::MIN_WIDTH as f32, m::DEFAULT_WIDTH as f32] {
                    let layout = Layout::new(&view, width, 720.0, &mut painter, None).unwrap();
                    check_geometry(&layout, dpi);
                    if matches!(view.page, PageView::Findings(_)) {
                        check_lines(&layout, &mut painter);
                    }
                }
            }
        }
    }
}

/// Only the last line of a text may be too wide: another one follows a line of the same column
/// that is not full.
fn check_lines(layout: &Layout, painter: &mut Painter) {
    for block in &layout.blocks {
        for pair in block.texts.windows(2) {
            let same = pair[0].rect.left == pair[1].rect.left
                && pair[0].rect.bottom == pair[1].rect.top
                && (pair[0].ink, pair[0].style) == (pair[1].ink, pair[1].style);
            if same {
                let used = painter.width(&pair[0].text, pair[0].style).unwrap();
                let room = pair[0].rect.width();
                assert!(used <= room + 0.5, "{used} in {room}: {}", pair[0].text);
            }
        }
    }
}

#[test]
fn a_summary_has_three_lines_and_a_reason_is_said_once() {
    let layout = layout(&findings(vec![card(1, &names()[1])]), 640.0);
    let card = &layout.blocks[1];
    let summary = card.texts.iter().filter(|text| text.ink == Ink::Text);
    assert_eq!(summary.count(), 3);
    let reasons = card.texts.iter().filter(|text| text.text == ONLY_WATCHING);
    assert_eq!(reasons.count(), 1);
}

#[test]
fn a_path_is_shown_to_its_last_character() {
    let path = format!(r"C:\Users\user\{}\end.exe", "folder name\\".repeat(800));
    let view = findings(vec![CardView {
        path: Some(path.clone()),
        ..card(1, "x")
    }]);
    for width in [640.0, 1100.0] {
        let layout = layout(&view, width);
        let lines = layout.blocks[1].texts.iter().map(|text| text.text.as_str());
        let shown: String = lines.collect::<Vec<_>>().concat();
        let bare = |text: &str| text.replace(' ', "");
        assert!(bare(&shown).contains(&bare(&path)));
    }
}

/// Reading order: every control comes under or on the right of the one before.
#[test]
fn the_keyboard_follows_the_reading_order() {
    for view in pages("setup.exe") {
        for width in [640.0, 1100.0] {
            let controls = layout(&view, width).controls(&State::default());
            assert!(controls.len() > 5);
            for pair in controls.windows(2) {
                let (a, b) = (pair[0].1, pair[1].1);
                assert!(
                    b.top >= a.bottom || (b.left >= a.right && b.top < a.bottom),
                    "{:?} comes before {:?}",
                    pair[0].0,
                    pair[1].0
                );
            }
        }
    }
}

pub(crate) fn centre(rect: Rect) -> Point {
    Point {
        x: (rect.left + rect.right) / 2.0,
        y: (rect.top + rect.bottom) / 2.0,
    }
}

#[test]
fn a_click_finds_what_is_under_it() {
    for view in pages("setup.exe") {
        let layout = Layout::new(&view, 1100.0, 400.0, &mut Wide, None).unwrap();
        assert!(layout.max_scroll > 0.0 || layout.blocks.len() < 4);
        for scroll in [0.0, 100.0, f32::MAX] {
            let state = State {
                scroll,
                ..State::default()
            };
            for (target, rect, enabled) in layout.controls(&state) {
                let point = centre(rect);
                let reachable = enabled && (target.floats() || layout.viewport.contains(point));
                let hit = layout.hit(point, &state);
                assert_eq!(hit == Some(target), reachable, "{target:?} at {scroll}");
            }
        }
    }
}

#[test]
fn a_switch_takes_clicks_on_its_whole_row() {
    let layout = layout(&settings("this", false), 1100.0);
    let card = &layout.blocks[1];
    let switch = Target::Switch(Setting::ObserveOnly);
    let piece = card.controls.iter().find(|piece| piece.target == switch);
    let area = piece.unwrap().area.down(card.top);
    let left = Point {
        x: area.left + 5.0,
        y: area.top + 5.0,
    };
    assert_eq!(layout.hit(left, &State::default()), Some(switch));
}

#[test]
fn settings_say_a_shared_reason_once() {
    let mut view = settings("this", false);
    if let PageView::Settings(page) = &mut view.page {
        page.groups[0].rows[1].off = Some("Not now.".into());
    }
    let layout = layout(&view, 1100.0);
    let texts = layout.blocks.iter().flat_map(|block| &block.texts);
    assert_eq!(texts.filter(|text| text.text == "Not now.").count(), 1);
}

#[test]
fn the_scrollbar_reaches_both_ends() {
    let long = layout(&pages("setup.exe")[0], 1100.0);
    let bars = [-5.0, f32::MAX].map(|scroll| long.scrollbar(scroll).unwrap());
    assert_eq!(bars[0].thumb.top, bars[0].track.top);
    assert!((bars[1].thumb.bottom - bars[1].track.bottom).abs() < 0.01);
    assert_eq!(long.scroll_at(bars[0].thumb.top), 0.0);
    assert!((long.scroll_at(bars[1].thumb.top) - long.max_scroll).abs() < 0.1);
    let hit = long.hit(centre(bars[0].track), &State::default());
    assert_eq!(hit, Some(Target::Scrollbar));

    let short = layout(&findings(Vec::new()), 1100.0);
    assert!(short.scrollbar(0.0).is_none());
    assert_eq!(short.scroll_at(300.0), 0.0);
}

#[test]
fn a_card_that_opens_pushes_the_others_down() {
    let layout = layout(&pages("setup.exe")[0], 1100.0);
    let state = State {
        opening: Some(Opening {
            card: 1,
            missing: 60.0,
        }),
        ..State::default()
    };
    let still = layout.placed(&State::default());
    let mut below = false;
    for ((block, moving), (_, still)) in layout.placed(&state).zip(still) {
        let opening = block.card == Some(1);
        assert_eq!(moving.top, still.top - if below { 60.0 } else { 0.0 });
        let missing = if below || opening { 60.0 } else { 0.0 };
        assert_eq!(moving.bottom, still.bottom - missing);
        below |= opening;
    }
    assert!(below);
}

#[test]
fn unchanged_cards_are_not_measured_again() {
    struct Counting(usize);
    impl Measure for Counting {
        fn width(&mut self, text: &str, style: TextStyle) -> Result<f32> {
            self.0 += 1;
            Wide.width(text, style)
        }
    }
    let before = findings((0..200).map(|id| card(id, "setup.exe")).collect());
    let mut measure = Counting(0);
    let mut old = Layout::new(&before, 1100.0, 720.0, &mut measure, None).unwrap();
    let whole = measure.0;

    let mut cards: Vec<_> = (1..200).map(|id| card(id, "setup.exe")).collect();
    cards.insert(0, card(900, "new.exe"));
    cards[7] = open_card(7, "setup.exe");
    let after = findings(cards);
    measure.0 = 0;
    let known = Some((&before, &mut old));
    let quick = Layout::new(&after, 1100.0, 720.0, &mut measure, known).unwrap();
    assert!(measure.0 < whole / 20, "{} of {whole}", measure.0);
    let plain = layout(&after, 1100.0);
    assert_eq!(format!("{quick:?}"), format!("{plain:?}"));
}

#[test]
fn a_window_with_no_room_still_has_a_layout() {
    for (width, height) in [(0.0, 0.0), (1.0, 1.0), (60.0, 40.0)] {
        for name in names() {
            for view in pages(&name) {
                let layout = Layout::new(&view, width, height, &mut Wide, None).unwrap();
                assert!(layout.max_scroll.is_finite());
            }
        }
    }
}
