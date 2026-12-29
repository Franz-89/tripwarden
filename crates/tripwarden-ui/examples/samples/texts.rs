//! What the invented PC has to say.
use super::choice;
use tripwarden_ui::view::*;

pub const THEME: (&str, &str) = ("Tema", "Sistema segue l'aspetto scelto in Windows.");
pub const LANGUAGE: (&str, &str) = (
    "Lingua",
    "Per la finestra e per gli avvisi. In questa prova i testi restano in italiano.",
);
pub const OBSERVE: (&str, &str) = (
    "Solo osservazione",
    "Tripwarden segnala e non tocca niente: i pulsanti che agiscono sono spenti.",
);
pub const HASHES: (&str, &str) = (
    "Elenchi di malware noto",
    "Confronta l'impronta dei file con gli elenchi scaricati; nessun file lascia il PC.",
);
pub const YARA: (&str, &str) = (
    "Regole YARA",
    "Cerca dentro i file i segni di famiglie di malware conosciute.",
);
pub const SCRIPTS: (&str, &str) = (
    "Registrazione completa degli script",
    "Windows annota il testo di ogni script PowerShell. Il registro può contenere password \
     scritte negli script.",
);
pub const IGNORED: (&str, &str) = (
    "Elementi ignorati",
    "Quello di cui hai chiesto di non essere più avvisato.",
);

pub struct Entry {
    pub id: u64,
    pub mark: Option<Mark>,
    title: String,
    when: String,
    path: Option<String>,
    summary: String,
    pub choices: Vec<(u32, &'static str)>,
    /// Why undoing is off.
    pub off: Option<String>,
    pub details: Option<DetailsView>,
    pub open: bool,
}

impl Entry {
    fn new(id: u64, mark: Option<Mark>, title: &str, when: &str, summary: &str) -> Self {
        Self {
            id,
            mark,
            title: title.into(),
            when: when.into(),
            path: None,
            summary: summary.into(),
            choices: Vec::new(),
            off: None,
            details: None,
            open: false,
        }
    }

    pub fn view(&self, buttons: Vec<ButtonView>, details: Option<DetailsView>) -> CardView {
        CardView {
            id: self.id,
            mark: self.mark,
            title: self.title.clone(),
            when: self.when.clone(),
            path: self.path.clone(),
            summary: self.summary.clone(),
            buttons,
            details,
        }
    }
}

pub fn button(id: u32, label: &str) -> ButtonView {
    ButtonView {
        id,
        kind: ButtonKind::Plain,
        label: label.into(),
        off: None,
    }
}

/// With the thousands apart, as Italian writes them.
pub fn number(value: u64) -> String {
    match value {
        0..1000 => value.to_string(),
        _ => format!("{}.{:03}", value / 1000, value % 1000),
    }
}

fn moment(time: &str, text: &str) -> MomentView {
    MomentView {
        time: time.into(),
        text: text.into(),
    }
}

fn section(title: &str, rows: &[(&str, &str)]) -> SectionView {
    SectionView {
        title: title.into(),
        rows: rows
            .iter()
            .map(|(label, value)| RowView {
                label: (*label).into(),
                value: (*value).into(),
            })
            .collect(),
    }
}

fn details(timeline: Vec<MomentView>, sections: Vec<SectionView>) -> Option<DetailsView> {
    Some(DetailsView {
        timeline_title: "Che cosa è successo".into(),
        timeline,
        sections,
    })
}

pub fn findings() -> Vec<Entry> {
    let high = Entry {
        choices: vec![
            (choice::QUARANTINE, "Annulla e metti in quarantena"),
            (choice::IGNORE, "Ignora"),
        ],
        details: details(
            vec![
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
            vec![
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
                            "Dove si trova",
                            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater",
                        ),
                        (
                            "Programma avviato",
                            r"C:\Users\[utente]\AppData\Roaming\updater.exe",
                        ),
                    ],
                ),
            ],
        ),
        ..Entry::new(
            41,
            Some(Mark::Level(Level::High)),
            "Rischio alto",
            "oggi, 18:48",
            "“setup.exe”, che non è firmato, è partito da una cartella da cui di solito non \
             partono programmi. 5 secondi dopo, Defender è stato impostato per ignorare tutti i \
             file “.exe”. 30 secondi dopo, è stato creato un avvio automatico, “updater”, per \
             “updater.exe”, che non è firmato.",
        )
    };
    vec![high, review()]
}

fn review() -> Entry {
    Entry {
        choices: vec![
            (choice::REMOVE_AUTOSTART, "Togli l'avvio automatico"),
            (choice::IGNORE, "Ignora"),
        ],
        details: details(
            vec![moment(
                "09:12:31",
                "È stato creato un avvio automatico, “sync”, che passa un indirizzo Internet a un \
                 programma di Windows che esegue script.",
            )],
            vec![section(
                "Avvio automatico",
                &[
                    ("Dove si trova", r"attività pianificata \sync"),
                    (
                        "Programma avviato",
                        "mshta.exe https://cdn.example.invalid/sync.hta",
                    ),
                ],
            )],
        ),
        ..Entry::new(
            40,
            Some(Mark::Level(Level::Review)),
            "Da controllare",
            "ieri, 09:12",
            "C'è un avvio automatico, “sync”, che passa un indirizzo Internet a un programma di \
             Windows che esegue script.",
        )
    }
}

/// The check found something more about a finding.
pub fn change(entry: &mut Entry) {
    entry.when = "adesso".into();
    entry
        .summary
        .push_str(" Adesso quel programma è aperto e ha avviato “sync-helper.exe”, non firmato.");
    if let Some(details) = &mut entry.details {
        details.timeline.push(moment(
            "19:02:17",
            "“mshta.exe” ha avviato “sync-helper.exe”, che non è firmato.",
        ));
    }
}

pub fn new_high(id: u64) -> Entry {
    Entry {
        choices: vec![
            (choice::QUARANTINE, "Metti in quarantena"),
            (choice::IGNORE, "Ignora"),
        ],
        details: details(
            vec![moment(
                "19:02:25",
                "“sync-helper.exe” è in un elenco di malware noto.",
            )],
            vec![section(
                "Programma",
                &[
                    (
                        "Percorso",
                        r"C:\Users\[utente]\AppData\Local\Temp\sync-helper.exe",
                    ),
                    ("Riconosciuto come", "Trojan.Example.Invalid"),
                    ("Impronta SHA-256", &"90ab13cd57ef2468".repeat(4)),
                ],
            )],
        ),
        ..Entry::new(
            id,
            Some(Mark::Level(Level::High)),
            "Rischio alto",
            "adesso",
            "“sync-helper.exe” è un malware noto: la sua impronta è in uno degli elenchi. È \
             aperto in questo momento.",
        )
    }
}

pub fn informative() -> Vec<Entry> {
    let entry = |id, when, summary| Entry {
        choices: vec![(choice::IGNORE, "Ignora")],
        ..Entry::new(
            id,
            Some(Mark::Level(Level::Info)),
            "Informazione",
            when,
            summary,
        )
    };
    vec![
        entry(
            12,
            "24/12/2026, 21:03",
            "Non è stato possibile controllare “archivio.exe”, perché è troppo grande o non si \
             riesce a leggere: non si sa se è firmato.",
        ),
        entry(
            11,
            "22/12/2026, 10:40",
            "Defender è stato impostato per ignorare la cartella “build”.",
        ),
        entry(
            10,
            "20/12/2026, 16:15",
            "“editor.exe”, che non è firmato, è partito da una cartella da cui di solito non \
             partono programmi.",
        ),
    ]
}

fn done(id: u64, tone: Tone, title: &str, when: &str, summary: &str) -> Entry {
    Entry {
        choices: vec![(choice::UNDO, "Riporta com'era")],
        ..Entry::new(id, Some(Mark::Tone(tone)), title, when, summary)
    }
}

pub fn history() -> Vec<Entry> {
    vec![
        Entry {
            details: details(
                vec![
                    moment("17:20:11", "“toolbar.exe” è stato chiuso."),
                    moment("17:20:12", "“toolbar.exe” è stato spostato in quarantena."),
                    moment("17:20:12", "L'avvio automatico “toolbar” è stato tolto."),
                ],
                vec![section(
                    "File",
                    &[
                        (
                            "Percorso",
                            r"C:\Users\[utente]\AppData\Local\Toolbar\toolbar.exe",
                        ),
                        ("Impronta SHA-256", &"0f1e2d3c4b5a6978".repeat(4)),
                    ],
                )],
            ),
            ..done(
                31,
                Tone::Good,
                "Messo in quarantena “toolbar.exe”",
                "oggi, 17:20",
                "Fatto. Il programma è stato chiuso, il file è in quarantena e l'avvio \
                 automatico “toolbar” è stato tolto.",
            )
        },
        done(
            30,
            Tone::Attention,
            "Tolto l'avvio automatico “helper”",
            "ieri, 22:05",
            "Fatto solo in parte: l'avvio automatico è stato tolto, ma “helper.exe” era cambiato \
             nel frattempo e non è stato toccato.",
        ),
        Entry {
            off: Some("Windows non permette di riaprire un programma chiuso.".into()),
            ..done(
                29,
                Tone::Good,
                "Chiuso “miner.exe”",
                "26/12/2026, 14:31",
                "Fatto. Il programma era aperto e usava tutto il processore.",
            )
        },
        Entry {
            off: Some("Non è stato cambiato niente.".into()),
            ..done(
                28,
                Tone::Bad,
                "Defender non è stato riattivato",
                "25/12/2026, 08:12",
                "Non riuscito: questo PC è gestito da un'organizzazione, che decide lei.",
            )
        },
        Entry {
            off: Some("Già annullato oggi, 09:00.".into()),
            ..done(
                27,
                Tone::Off,
                "Tolta l'esclusione di Defender “D:\\Giochi”",
                "23/12/2026, 19:44",
                "Annullato: Defender ignora di nuovo quella cartella.",
            )
        },
    ]
}

pub fn older(id: u64) -> Entry {
    done(
        id,
        Tone::Good,
        "Tolto l'avvio automatico “promo”",
        "novembre 2026",
        "Fatto. Il programma non parte più da solo.",
    )
}

pub fn undone(entry: &mut Entry) {
    entry.mark = Some(Mark::Tone(Tone::Off));
    entry.summary = "Annullato: tutto è tornato come prima.".into();
    entry.off = Some("Già annullato adesso.".into());
}

pub fn moved(id: u64) -> Entry {
    done(
        id,
        Tone::Good,
        "Messo in quarantena “setup.exe”",
        "adesso",
        "Fatto. Il programma è stato chiuso e il file è in quarantena.",
    )
}

pub fn removed(id: u64) -> Entry {
    done(
        id,
        Tone::Good,
        "Tolto l'avvio automatico “sync”",
        "adesso",
        "Fatto. Il programma non parte più da solo.",
    )
}

pub fn restored(id: u64) -> Entry {
    Entry {
        off: Some("Per annullare, rimetti il file in quarantena dalla segnalazione.".into()),
        ..done(
            id,
            Tone::Attention,
            "Ripristinato un file dalla quarantena",
            "adesso",
            "Il file è tornato al suo posto e può di nuovo avviarsi.",
        )
    }
}

pub fn deleted(id: u64) -> Entry {
    Entry {
        off: Some("Un file eliminato non si può recuperare.".into()),
        ..done(
            id,
            Tone::Good,
            "Eliminato un file dalla quarantena",
            "adesso",
            "Fatto. Il file non c'è più.",
        )
    }
}

fn held(id: u64, name: &str, path: &str, when: &str, summary: &str) -> Entry {
    Entry {
        path: Some(path.into()),
        choices: vec![(choice::RESTORE, "Ripristina"), (choice::DELETE, "Elimina")],
        ..Entry::new(id, None, name, when, summary)
    }
}

pub fn quarantined(id: u64) -> Entry {
    held(
        id,
        "setup.exe",
        r"C:\Users\[utente]\Downloads\setup.exe",
        "da adesso",
        "Programma non firmato che ha spento una parte di Defender. 1,2 MB",
    )
}

pub fn quarantine() -> Vec<Entry> {
    vec![
        held(
            31,
            "toolbar.exe",
            r"C:\Users\[utente]\AppData\Local\Toolbar\toolbar.exe",
            "da oggi, 17:20",
            "Riconosciuto come Adware.Example.Invalid. 3,4 MB",
        ),
        held(
            21,
            "fattura-dicembre.pdf.exe",
            &format!(
                r"C:\Users\[utente]\Documents\Posta\Allegati\{}fattura-dicembre.pdf.exe",
                r"Messaggi ricevuti\Fornitori e clienti\Da controllare con calma\".repeat(3)
            ),
            "dal 19/12/2026",
            "Un programma che finge di essere un documento. 812 KB",
        ),
    ]
}

pub fn ignore(id: u64, finding: &Entry) -> Entry {
    Entry {
        choices: vec![(choice::FORGET, "Non ignorare più")],
        ..Entry::new(id, None, &finding.title, "da adesso", &finding.summary)
    }
}

pub fn ignored() -> Vec<Entry> {
    let entry = |id, title, when, summary| Entry {
        choices: vec![(choice::FORGET, "Non ignorare più")],
        ..Entry::new(id, None, title, when, summary)
    };
    vec![
        entry(
            51,
            "Il programma “build-tool.exe”",
            "dal 18/12/2026",
            "Riconosciuto dalla sua impronta: se il file cambia, Tripwarden torna ad avvisarti.",
        ),
        entry(
            50,
            "L'avvio automatico “backup”",
            "dal 02/12/2026",
            "Vale finché avvia lo stesso programma, “backup.cmd”.",
        ),
    ]
}

pub fn notes() -> Vec<NoteView> {
    let note = |title: &str, paragraphs: &[&str]| NoteView {
        title: title.into(),
        paragraphs: paragraphs.iter().map(|text| (*text).into()).collect(),
    };
    vec![
        note(
            "Che cosa Tripwarden non può fare",
            &[
                "Reagisce in pochi secondi: un programma malevolo può agire prima dell'avviso.",
                "Un malware con privilegi di amministratore può fermarlo, e la conferma di \
                 amministratore di Windows a volte si può aggirare.",
                "Non sostituisce i backup e gli aggiornamenti.",
            ],
        ),
        note(
            "Informazioni",
            &["Tripwarden 0.1.0. Lavora accanto a Microsoft Defender e non lo sostituisce."],
        ),
    ]
}
