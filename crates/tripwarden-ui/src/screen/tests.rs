use super::*;
use crate::{gfx::Graphics, metrics::Dpi, view::*};

/// Every character as wide as a wide letter: worse than any real text.
struct Wide;
impl Measure for Wide {
    fn width(&mut self, text: &str, _: TextStyle) -> Result<f32> {
        Ok(text.chars().count() as f32 * 9.0)
    }
}

fn button(label: &str, off: Option<&str>) -> ButtonView {
    ButtonView {
        label: label.into(),
        main: false,
        off: off.map(Into::into),
    }
}

fn finding(id: u64, name: &str) -> FindingView {
    FindingView {
        id,
        level: Level::High,
        title: "High risk".into(),
        when: "today, 18:48".into(),
        summary: format!("“{name}”, which is not signed, started from an unusual folder. ")
            .repeat(4),
        buttons: vec![
            button("Undo everything and move to quarantine", None),
            button(
                "Remove the program that starts by itself",
                Some("Only watching."),
            ),
            button("Forget", Some("Only watching.")),
            button("Details", None),
        ],
        details: Some(DetailsView {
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
                    RowView {
                        label: "Path".into(),
                        value: format!(r"C:\Users\user\{name}"),
                    },
                    RowView {
                        label: format!("Label {name}"),
                        value: String::new(),
                    },
                ],
            }],
        }),
    }
}

pub(crate) fn screen(name: &str) -> ScreenView {
    ScreenView {
        tabs: ["Findings", "History", "Quarantine"]
            .map(|label| TabView {
                label: label.into(),
                badge: Some(BadgeView {
                    count: "12".into(),
                    level: Level::High,
                }),
            })
            .into(),
        selected_tab: 0,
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
        empty: Some("Nothing to review.".into()),
        findings: vec![finding(1, name), finding(2, name)],
        informative: Some(GroupView {
            title: "Informative".into(),
            count: "1".into(),
            open: Some(vec![finding(3, name)]),
        }),
        footer: format!("1 to review, {name}"),
    }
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
    let buttons = block.buttons.iter().map(|button| button.rect);
    let marks = block.dot.iter().map(|(rect, _)| *rect);
    let arrows = block.chevron.iter().map(|(rect, _)| *rect);
    texts
        .chain(buttons)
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
    assert_inside(layout.footer_text.rect, layout.footer);

    let cards: Vec<_> = layout.blocks.iter().map(|block| block.rect).collect();
    assert_apart(&cards, dpi);
    for pair in cards.windows(2) {
        assert!((pair[1].top - pair[0].bottom - m::GAP).abs() < 0.01);
    }
    for block in &layout.blocks {
        assert_eq!(block.rect.left, m::EDGE);
        assert_eq!(block.rect.right, layout.width - m::EDGE);
        let contents = contents(block);
        for &rect in &contents {
            assert_inside(rect, block.rect.inset(8.0, 0.0));
        }
        assert_apart(&contents, dpi);
    }
}

#[test]
fn nothing_overlaps_or_leaves_its_card() {
    for name in names() {
        for width in [m::MIN_WIDTH as f32, m::DEFAULT_WIDTH as f32] {
            let layout = Layout::new(&screen(&name), width, 720.0, &mut Wide).unwrap();
            for dpi in [96, 144, 192] {
                check_geometry(&layout, Dpi::new(dpi));
            }
        }
    }
}

#[test]
fn real_text_fits_its_place_or_ends_with_an_ellipsis() {
    for dpi in [96, 144, 192].map(Dpi::new) {
        let mut gfx = Graphics::new((1, 1), dpi).unwrap();
        for name in names() {
            for width in [m::MIN_WIDTH as f32, m::DEFAULT_WIDTH as f32] {
                let mut view = screen(&name);
                // No reason right under the note, in the same column.
                view.status.check.state = CheckState::Ready;
                let layout = Layout::new(&view, width, 720.0, &mut gfx).unwrap();
                check_geometry(&layout, dpi);
                for block in &layout.blocks {
                    // Only the last line of a text may be too wide: another one follows a line
                    // of the same column that is not full.
                    for pair in block.texts.windows(2) {
                        let same = pair[0].rect.left == pair[1].rect.left
                            && pair[0].rect.bottom == pair[1].rect.top
                            && (pair[0].ink, pair[0].style) == (pair[1].ink, pair[1].style);
                        if same {
                            let used = gfx.measure(&pair[0].text, pair[0].style).unwrap();
                            let room = pair[0].rect.width();
                            assert!(used <= room + 0.5, "{used} in {room}: {}", pair[0].text);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_summary_has_three_lines_at_most() {
    let mut view = screen("");
    view.findings = vec![finding(1, &names()[1])];
    view.findings[0].details = None;
    let layout = Layout::new(&view, 640.0, 720.0, &mut Wide).unwrap();
    let card = &layout.blocks[2];
    let summary = card.texts.iter().filter(|text| text.ink == Ink::Text);
    assert_eq!(summary.count(), 3);
    // The same reason twice is said once.
    let reasons = card
        .texts
        .iter()
        .filter(|text| text.text == "Only watching.");
    assert_eq!(reasons.count(), 1);
}

#[test]
fn the_keyboard_follows_the_reading_order() {
    for width in [640.0, 1100.0] {
        let layout = Layout::new(&screen("setup.exe"), width, 720.0, &mut Wide).unwrap();
        let order = layout.focus_order();
        assert_eq!(
            order[..5],
            [
                Target::Tab(0),
                Target::Tab(1),
                Target::Tab(2),
                Target::Settings,
                // The check is off, so the first stop is in the first card.
                Target::Button {
                    finding: 1,
                    index: 0
                },
            ]
        );
        assert!(!order.contains(&Target::Check));
        assert!(order.contains(&Target::Group));
        let controls = layout.controls(0.0);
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

#[test]
fn a_click_finds_what_is_under_it() {
    let layout = Layout::new(&screen("setup.exe"), 1100.0, 720.0, &mut Wide).unwrap();
    let centre = |rect: Rect| Point {
        x: (rect.left + rect.right) / 2.0,
        y: (rect.top + rect.bottom) / 2.0,
    };
    assert!(layout.max_scroll > 0.0);
    for scroll in [0.0, 200.0, f32::MAX] {
        for (target, rect, enabled) in layout.controls(scroll) {
            let point = centre(rect);
            let floats = matches!(target, Target::Tab(_) | Target::Settings);
            let reachable = enabled && (floats || layout.viewport.contains(point));
            let hit = layout.hit(point, scroll);
            assert_eq!(hit == Some(target), reachable, "{target:?} at {scroll}");
        }
    }
    let bar = layout.scrollbar(0.0).unwrap();
    assert_eq!(layout.hit(centre(bar.track), 0.0), Some(Target::Scrollbar));
}

#[test]
fn the_scrollbar_reaches_both_ends() {
    let layout = Layout::new(&screen("setup.exe"), 1100.0, 720.0, &mut Wide).unwrap();
    let (first, last) = (
        layout.scrollbar(-5.0).unwrap(),
        layout.scrollbar(f32::MAX).unwrap(),
    );
    assert_eq!(first.thumb.top, first.track.top);
    assert!((last.thumb.bottom - last.track.bottom).abs() < 0.01);

    let mut short = screen("");
    short.findings.clear();
    short.informative = None;
    let layout = Layout::new(&short, 1100.0, 720.0, &mut Wide).unwrap();
    assert!(layout.scrollbar(0.0).is_none());
}

#[test]
fn a_window_with_no_room_still_has_a_layout() {
    for (width, height) in [(0.0, 0.0), (1.0, 1.0), (60.0, 40.0)] {
        for name in names() {
            let layout = Layout::new(&screen(&name), width, height, &mut Wide).unwrap();
            assert!(layout.max_scroll.is_finite());
        }
    }
}
