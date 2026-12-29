//! Saves the Findings screen as PNG pictures, with invented findings:
//! `cargo run -p tripwarden-ui --example preview -- <folder>`

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    windows_only::main()
}

#[cfg(windows)]
mod windows_only {
    use std::{error::Error, path::PathBuf};
    use tripwarden_ui::{
        Image, Painter, Scene,
        metrics::{DEFAULT_HEIGHT, DEFAULT_WIDTH, Dpi, MIN_WIDTH},
        screen::{State, Target},
        theme::{Color, Theme},
        view::*,
    };

    struct Shot {
        name: &'static str,
        view: ScreenView,
        theme: Theme,
        /// In DIPs.
        size: (u32, u32),
        dpi: u32,
        state: State,
    }

    impl Shot {
        fn new(name: &'static str, view: ScreenView, dark: bool) -> Self {
            Self {
                name,
                view,
                theme: Theme::new(dark, Color::rgb(0x0067c0)),
                size: (DEFAULT_WIDTH, DEFAULT_HEIGHT),
                dpi: 96,
                state: State::default(),
            }
        }
    }

    pub fn main() -> Result<(), Box<dyn Error>> {
        let folder = PathBuf::from(
            std::env::args_os()
                .nth(1)
                .ok_or("usage: preview <folder>")?,
        );
        std::fs::create_dir_all(&folder)?;
        let mut painter = Painter::new()?;
        for shot in shots() {
            let image = painter.draw(&Scene {
                view: &shot.view,
                size: (shot.size.0 * shot.dpi / 96, shot.size.1 * shot.dpi / 96),
                dpi: Dpi::new(shot.dpi),
                theme: shot.theme,
                state: shot.state,
            })?;
            let path = folder.join(shot.name).with_extension("png");
            std::fs::write(&path, png(&image))?;
            println!("{}", path.display());
        }
        Ok(())
    }

    fn shots() -> Vec<Shot> {
        let open = |mut view: ScreenView| {
            view.findings[0].details = Some(details());
            view.findings[0].buttons[1].label = "Nascondi dettagli".into();
            view
        };
        let mut group = findings();
        if let Some(informative) = &mut group.informative {
            informative.open = Some(vec![informative_finding()]);
        }
        let button = |index| Some(Target::Button { finding: 41, index });
        vec![
            Shot::new("light", findings(), false),
            Shot::new("dark", findings(), true),
            Shot {
                dpi: 144,
                ..Shot::new("dark-150", findings(), true)
            },
            Shot {
                size: (MIN_WIDTH, DEFAULT_HEIGHT),
                ..Shot::new("narrow", findings(), false)
            },
            Shot {
                size: (MIN_WIDTH, DEFAULT_HEIGHT),
                state: State {
                    scroll: 150.0,
                    ..State::default()
                },
                ..Shot::new("narrow-open-dark", open(findings()), true)
            },
            Shot::new("open", open(findings()), false),
            Shot {
                state: State {
                    scroll: 260.0,
                    hover: Some(Target::Scrollbar),
                    ..State::default()
                },
                ..Shot::new("open-dark-scrolled", open(findings()), true)
            },
            Shot {
                state: State {
                    hover: button(1),
                    focus: button(0),
                    ..State::default()
                },
                ..Shot::new("keyboard-and-mouse", group, false)
            },
            Shot::new("empty", empty(), false),
            Shot::new("stopped", stopped(), true),
            Shot::new("checking", checking(), false),
            Shot::new("checking-dark", checking(), true),
            Shot::new("hostile", hostile(), false),
            Shot {
                theme: Theme::with_high_contrast(
                    [0x000000, 0xffffff, 0x1aebff, 0x3ff23f].map(Color::rgb),
                ),
                state: State {
                    hover: Some(Target::Group),
                    focus: button(1),
                    ..State::default()
                },
                ..Shot::new("high-contrast", findings(), true)
            },
        ]
    }

    fn button(label: &str) -> ButtonView {
        ButtonView {
            label: label.into(),
            main: false,
            off: None,
        }
    }

    fn tabs(badge: Option<(&str, Level)>) -> Vec<TabView> {
        ["Segnalazioni", "Cronologia", "Quarantena"]
            .into_iter()
            .enumerate()
            .map(|(index, label)| TabView {
                label: label.into(),
                badge: badge
                    .filter(|_| index == 0)
                    .map(|(count, level)| BadgeView {
                        count: count.into(),
                        level,
                    }),
            })
            .collect()
    }

    fn findings() -> ScreenView {
        ScreenView {
            tabs: tabs(Some(("2", Level::High))),
            selected_tab: 0,
            status: StatusView {
                tone: Tone::Bad,
                headline: "C'è un rischio alto da controllare".into(),
                notes: vec!["Solo osservazione: Tripwarden segnala e non tocca niente.".into()],
                check: CheckView {
                    label: "Controlla ora".into(),
                    state: CheckState::Ready,
                },
            },
            empty: None,
            findings: vec![
                FindingView {
                    id: 41,
                    level: Level::High,
                    title: "Rischio alto".into(),
                    when: "oggi, 18:48".into(),
                    summary: "“setup.exe”, che non è firmato, è partito da una cartella da cui di \
                              solito non partono programmi. 5 secondi dopo, Defender è stato \
                              impostato per ignorare tutti i file “.exe”. 30 secondi dopo, è \
                              stato creato un avvio automatico, “updater”, per “updater.exe”, \
                              che non è firmato."
                        .into(),
                    buttons: vec![
                        ButtonView {
                            main: true,
                            ..button("Annulla e metti in quarantena")
                        },
                        button("Dettagli"),
                        button("Ignora"),
                    ],
                    details: None,
                },
                FindingView {
                    id: 40,
                    level: Level::Review,
                    title: "Da controllare".into(),
                    when: "ieri, 09:12".into(),
                    summary: "C'è un avvio automatico, “sync”, che passa un indirizzo Internet a \
                              un programma di Windows che esegue script."
                        .into(),
                    buttons: vec![
                        ButtonView {
                            main: true,
                            off: Some(
                                "In sola osservazione le azioni sono spente. Si cambia nelle \
                                 impostazioni."
                                    .into(),
                            ),
                            ..button("Togli l'avvio automatico")
                        },
                        button("Dettagli"),
                        button("Ignora"),
                    ],
                    details: None,
                },
            ],
            informative: Some(GroupView {
                title: "Informative".into(),
                count: "13".into(),
                open: None,
            }),
            footer: "1 rischio alto · 1 da rivedere · 13 informative · nessun evento perso".into(),
        }
    }

    fn informative_finding() -> FindingView {
        FindingView {
            id: 12,
            level: Level::Info,
            title: "Informazione".into(),
            when: "24/12/2026, 21:03".into(),
            summary: "Non è stato possibile controllare “archivio.exe”, perché è troppo grande o \
                      non si riesce a leggere: non si sa se è firmato."
                .into(),
            buttons: vec![button("Dettagli"), button("Ignora")],
            details: None,
        }
    }

    fn details() -> DetailsView {
        let moment = |time: &str, text: &str| MomentView {
            time: time.into(),
            text: text.into(),
        };
        let section = |title: &str, rows: &[(&str, &str)]| SectionView {
            title: title.into(),
            rows: rows
                .iter()
                .map(|(label, value)| RowView {
                    label: (*label).into(),
                    value: (*value).into(),
                })
                .collect(),
        };
        DetailsView {
            timeline_title: "Che cosa è successo".into(),
            timeline: vec![
                moment(
                    "18:48:04",
                    "“setup.exe”, che non è firmato, è partito da una cartella da cui di solito \
                     non partono programmi.",
                ),
                moment(
                    "18:48:09",
                    "Defender è stato impostato per ignorare tutti i file “.exe”.",
                ),
                moment(
                    "18:48:39",
                    "È stato creato un avvio automatico, “updater”, per “updater.exe”, che non è \
                     firmato.",
                ),
            ],
            sections: vec![
                section(
                    "Programma",
                    &[
                        ("Percorso", r"C:\Users\[utente]\Downloads\setup.exe"),
                        (
                            "Comando",
                            r#""C:\Users\[utente]\Downloads\setup.exe" /quiet"#,
                        ),
                        ("Firma", "nessuna"),
                        ("Impronta SHA-256", &"4be1f0a97c25d386".repeat(4)),
                        ("Scaricato da", "https://download.example.invalid/setup.exe"),
                    ],
                ),
                section("Esclusione di Defender", &[("File", ".exe")]),
                section(
                    "Avvio automatico",
                    &[
                        (
                            "Avvio automatico",
                            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater",
                        ),
                        (
                            "Programma avviato",
                            r"C:\Users\[utente]\AppData\Roaming\updater.exe",
                        ),
                    ],
                ),
            ],
        }
    }

    fn empty() -> ScreenView {
        let mut view = findings();
        view.tabs = tabs(None);
        view.status.tone = Tone::Good;
        view.status.headline = "Tutto funziona".into();
        view.findings.clear();
        view.empty = Some(
            "Nessuna segnalazione da rivedere. Tripwarden non può vedere tutto: questo non \
             garantisce che il PC sia pulito."
                .into(),
        );
        view.footer = "Nessuna da rivedere · 13 informative · nessun evento perso".into();
        view
    }

    fn stopped() -> ScreenView {
        let mut view = empty();
        view.status = StatusView {
            tone: Tone::Off,
            headline: "Il servizio è fermo".into(),
            notes: vec!["Tripwarden adesso non controlla niente.".into()],
            check: CheckView {
                label: "Controlla ora".into(),
                state: CheckState::Unavailable {
                    reason: "Il controllo torna disponibile quando il servizio riparte.".into(),
                },
            },
        };
        view.empty = Some("Le segnalazioni si vedono quando il servizio riparte.".into());
        view.informative = None;
        view.footer = "Non collegato al servizio".into();
        view
    }

    fn checking() -> ScreenView {
        let mut view = findings();
        view.tabs = tabs(Some(("1", Level::Review)));
        view.findings.remove(0);
        view.status = StatusView {
            tone: Tone::Attention,
            headline: "Controllo in corso".into(),
            notes: vec![
                "Tripwarden esamina i programmi che partono da soli e quelli aperti.".into(),
            ],
            check: CheckView {
                label: "340 di 1.200".into(),
                state: CheckState::Running {
                    done: 340,
                    total: 1200,
                },
            },
        };
        view.footer = "1 da rivedere · 13 informative · nessun evento perso".into();
        view
    }

    /// Names a program could choose to break the page.
    fn hostile() -> ScreenView {
        let mut view = findings();
        let name = "un-nome-lunghissimo-senza-spazi-".repeat(40);
        view.status.check.label = "Riprova tra 40 s".into();
        view.status.check.state = CheckState::Wait;
        let finding = &mut view.findings[0];
        finding.summary = format!("“{name}.exe” è partito da una cartella insolita.");
        finding.details = Some(DetailsView {
            timeline_title: "Che cosa è successo".into(),
            timeline: vec![MomentView {
                time: "18:48:04".into(),
                text: format!("È partito “{name}.exe”."),
            }],
            sections: vec![SectionView {
                title: "Programma".into(),
                rows: vec![
                    RowView {
                        label: "Percorso".into(),
                        value: format!(r"C:\Users\[utente]\{name}.exe"),
                    },
                    RowView {
                        label: "Nome".into(),
                        value: "名前 שם اسم é́́́́ 🦀".into(),
                    },
                ],
            }],
        });
        view
    }

    /// An uncompressed PNG: big, but a few lines and no dependency.
    fn png(image: &Image) -> Vec<u8> {
        let mut rows = Vec::new();
        for row in image.rgb.chunks_exact(image.width as usize * 3) {
            rows.push(0);
            rows.extend_from_slice(row);
        }
        let mut data = vec![0x78, 0x01];
        let mut blocks = rows.chunks(0xffff).peekable();
        while let Some(block) = blocks.next() {
            let length = block.len() as u16;
            data.push(u8::from(blocks.peek().is_none()));
            data.extend(length.to_le_bytes());
            data.extend((!length).to_le_bytes());
            data.extend_from_slice(block);
        }
        let (mut a, mut b) = (1_u32, 0_u32);
        for &byte in &rows {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        data.extend((b << 16 | a).to_be_bytes());

        let mut header = Vec::new();
        header.extend(image.width.to_be_bytes());
        header.extend(image.height.to_be_bytes());
        header.extend([8, 2, 0, 0, 0]);
        let mut file = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, content) in [(b"IHDR", &header), (b"IDAT", &data), (b"IEND", &Vec::new())] {
            file.extend((content.len() as u32).to_be_bytes());
            let start = file.len();
            file.extend_from_slice(kind);
            file.extend_from_slice(content);
            let sum = crc32(&file[start..]);
            file.extend(sum.to_be_bytes());
        }
        file
    }

    fn crc32(bytes: &[u8]) -> u32 {
        !bytes.iter().fold(!0, |crc, &byte| {
            (0..8).fold(crc ^ u32::from(byte), |crc, _| {
                (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
            })
        })
    }
}
