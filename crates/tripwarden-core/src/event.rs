//! Core event, process identity, and Windows path types.

use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

use crate::file::{FileAnalysis, FileFacts, Unexamined};
use crate::places::{BrowserExtension, BrowserShortcut, HostsEntry, ProxySetting};

/// Milliseconds since the Unix epoch (1970-01-01T00:00:00Z, UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(pub i64);

/// Unique identity of a process instance, distinguishing reused PIDs by start event time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub started: Timestamp,
}

/// Portable Windows path; comparisons ignore ASCII/Unicode simple case and treat `/` as `\`.
/// `lossy` is `true` when invalid UTF-16 code units were replaced (actions must not touch it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinPath {
    pub text: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lossy: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl WinPath {
    /// Creates a non-lossy Windows path from valid UTF-8 text.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            lossy: false,
        }
    }

    /// Decodes a UTF-16 Windows path, setting `lossy` to `true` on any lone surrogate.
    pub fn from_wide(units: &[u16]) -> Self {
        let mut text = String::with_capacity(units.len());
        let mut lossy = false;
        for decoded in char::decode_utf16(units.iter().copied()) {
            match decoded {
                Ok(ch) => text.push(ch),
                Err(_) => {
                    lossy = true;
                    text.push(char::REPLACEMENT_CHARACTER);
                }
            }
        }
        Self { text, lossy }
    }

    /// Returns the final path component, or `None` for empty paths, roots, UNC prefixes, `.`, or `..`.
    pub fn file_name(&self) -> Option<&str> {
        let trimmed = self.text.trim_end_matches(['\\', '/']);
        if trimmed.is_empty() || is_drive_prefix(trimmed) {
            return None;
        }
        if let Some(rest) = strip_unc_prefix(trimmed)
            && rest.split(['\\', '/']).filter(|s| !s.is_empty()).count() <= 2
        {
            return None;
        }
        let name = trimmed.rsplit(['\\', '/']).next()?;
        (!matches!(name, "" | "." | "..")).then_some(name)
    }

    /// Returns `true` if `self` equals or lies inside `folder` on a path separator boundary.
    pub fn starts_with_folder(&self, folder: &str) -> bool {
        let trimmed = folder.trim_end_matches(['\\', '/']);
        if trimmed.is_empty() {
            return false;
        }
        let mut path_chars = self.text.chars().map(norm_char);
        if trimmed
            .chars()
            .map(norm_char)
            .any(|w| path_chars.next() != Some(w))
        {
            return false;
        }
        match path_chars.next() {
            Some('\\') => true,
            None => !is_drive_prefix(trimmed) || !folder.ends_with(['\\', '/']),
            Some(_) => false,
        }
    }
}

impl PartialEq for WinPath {
    fn eq(&self, other: &Self) -> bool {
        self.lossy == other.lossy
            && self
                .text
                .chars()
                .map(norm_char)
                .eq(other.text.chars().map(norm_char))
    }
}

impl Eq for WinPath {}

impl Hash for WinPath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.lossy.hash(state);
        for ch in self.text.chars().map(norm_char) {
            ch.hash(state);
        }
    }
}

fn norm_char(ch: char) -> char {
    if ch == '/' {
        return '\\';
    }
    let mut upper = ch.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(folded), None) => folded,
        _ => ch,
    }
}

fn is_drive_prefix(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn strip_unc_prefix(text: &str) -> Option<&str> {
    let b = text.as_bytes();
    (b.len() >= 2 && matches!(b[0], b'\\' | b'/') && matches!(b[1], b'\\' | b'/'))
        .then(|| &text[2..])
}

/// A timestamped event observed by Tripwarden.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub at: Timestamp,
    pub kind: EventKind,
}

/// Whether a configuration item (exclusion or autostart entry) was added, removed, or `Present`:
/// found by an inventory, time of change unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Removed,
    Present,
}

/// Category of a Microsoft Defender exclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionKind {
    Path,
    Extension,
    Process,
}

/// Persistence mechanism where an autostart entry is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutostartKind {
    RunKey,
    StartupFolder,
    ScheduledTask,
    Service,
    WmiSubscription,
    Winlogon,
}

/// An autostart persistence entry; `target` is `None` when the executable path is unknown.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AutostartEntry {
    pub kind: AutostartKind,
    pub location: String,
    pub name: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WinPath>,
}

/// Tagged payload of an [`Event`]; every `Option` field is `None` when that fact is unknown, and an
/// empty `suspects` means no process could be linked to the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    ProcessStarted {
        process: ProcessKey,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<ProcessKey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image: Option<WinPath>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_line: Option<String>,
    },
    ProcessEnded {
        process: ProcessKey,
    },
    ScriptBlock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process: Option<ProcessKey>,
        text: String,
        truncated: bool,
    },
    DefenderDetection {
        threat: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    DefenderState {
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced_by_other: Option<bool>,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    DefenderExclusion {
        change: Change,
        kind: ExclusionKind,
        value: String,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    Autostart {
        change: Change,
        entry: AutostartEntry,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    /// Added again with another content when it changes, as for an autostart entry.
    BrowserExtension {
        change: Change,
        extension: BrowserExtension,
        /// Whether an organisation manages this PC.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        managed: Option<bool>,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    Proxy {
        change: Change,
        proxy: ProxySetting,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    Hosts {
        change: Change,
        entry: HostsEntry,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    /// The `hosts` file is there and was not read, so what it says now is not known; `removed`
    /// once it is read again. What was learnt from its lines stays. Real files, even the largest
    /// public blocking lists, take a few megabytes: the collector reads at least 64 MiB before
    /// it says [`Unexamined::TooLarge`].
    ///
    /// While the file stays held or unreadable the collector sends `added` again at each failed
    /// reading, at least a minute after the previous one: a file held for long weighs more.
    HostsUnread {
        change: Change,
        reason: Unexamined,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    /// A folder that says what starts, as the startup folders and those with the shortcuts of the
    /// browsers, is not being read to its end, so something in it may not be known: `removed`
    /// once it was read whole. Whoever fills it on purpose delays what is really there.
    ///
    /// `location` is the folder that is watched, one for each place and user, never one inside
    /// it: those can be made by the thousand. The reason is [`Unexamined::TooLarge`] for more
    /// entries than are read at a time, [`Unexamined::Held`] when another program keeps it from
    /// being read, and [`Unexamined::Unreadable`] when it did not end for another reason. The
    /// suspects are the programs that may have filled or held it. While it lasts it can be sent
    /// again, with the same `change`: found so at the start, it stays `present`.
    FolderUnread {
        change: Change,
        location: WinPath,
        reason: Unexamined,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    /// Added again with other arguments or another program when it changes.
    Shortcut {
        change: Change,
        shortcut: BrowserShortcut,
        #[serde(default)]
        suspects: Vec<ProcessKey>,
    },
    FileFacts {
        facts: FileFacts,
    },
    FileAnalysis {
        analysis: FileAnalysis,
    },
    EventsLost {
        count: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::{AnalysisOutcome, KnownMalware, MalwareSource, Sha256, Signature, YaraMatch};
    use crate::finding::Weight;

    fn key(pid: u32, started: i64) -> ProcessKey {
        ProcessKey {
            pid,
            started: Timestamp(started),
        }
    }

    #[test]
    fn every_event_kind_survives_json_round_trip() {
        let (h, p) = (Sha256([0xab; 32]), key(42, 1_700_000_000_000));
        let path = WinPath::new(r"C:\Users\user\app.exe");
        let entry = AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "Updater".into(),
            command: path.text.clone(),
            target: Some(path.clone()),
        };
        let kinds = [
            EventKind::ProcessStarted {
                process: p,
                parent: Some(key(4, 1_699_999_999_000)),
                image: Some(path.clone()),
                command_line: Some("app.exe --check".into()),
            },
            EventKind::ProcessEnded { process: p },
            EventKind::ScriptBlock {
                process: Some(p),
                text: "ok".into(),
                truncated: false,
            },
            EventKind::DefenderDetection {
                threat: "Test".into(),
                target: Some(path.text.clone()),
            },
            EventKind::DefenderState {
                enabled: false,
                replaced_by_other: Some(false),
                suspects: vec![p],
            },
            EventKind::DefenderExclusion {
                change: Change::Added,
                kind: ExclusionKind::Extension,
                value: ".exe".into(),
                suspects: vec![p],
            },
            EventKind::Autostart {
                change: Change::Added,
                entry,
                suspects: vec![p],
            },
            EventKind::FileFacts {
                facts: FileFacts {
                    real_path: None,
                    path,
                    sha256: Some(h),
                    signature: Some(Signature::Unsigned),
                    from_internet: Some(true),
                    hidden: Some(false),
                    unexamined: None,
                },
            },
            EventKind::FileAnalysis {
                analysis: FileAnalysis {
                    path: WinPath::new(r"C:\Users\user\sample.exe"),
                    sha256: Some(h),
                    outcome: AnalysisOutcome::Completed {
                        yara: vec![YaraMatch {
                            rule: "r".into(),
                            weight: Weight::Medium,
                            author: None,
                        }],
                    },
                    known: Some(KnownMalware {
                        name: Some("Mal".into()),
                        source: MalwareSource::HashList,
                    }),
                },
            },
            EventKind::EventsLost { count: 7 },
            EventKind::BrowserExtension {
                change: Change::Added,
                extension: crate::BrowserExtension {
                    scope: Default::default(),
                    browser: crate::Browser::Edge,
                    id: "abcdefghijklmnop".into(),
                    source: crate::ExtensionSource::Policy,
                    update_url: Some("https://ext.invalid/update".into()),
                },
                managed: Some(false),
                suspects: vec![p],
            },
            EventKind::Hosts {
                change: Change::Removed,
                entry: crate::HostsEntry {
                    address: "0.0.0.0".into(),
                    host: "example.invalid".into(),
                },
                suspects: vec![p],
            },
            EventKind::HostsUnread {
                change: Change::Present,
                reason: crate::Unexamined::TooLarge,
                suspects: vec![p],
            },
            EventKind::FolderUnread {
                change: Change::Added,
                location: WinPath::new(r"C:\Users\user\Desktop"),
                reason: crate::Unexamined::TooLarge,
                suspects: vec![p],
            },
            EventKind::Shortcut {
                change: Change::Added,
                shortcut: crate::BrowserShortcut {
                    scope: Default::default(),
                    path: WinPath::new(r"C:\Users\user\a.lnk"),
                    target: WinPath::new(r"C:\Users\user\app.exe"),
                    arguments: "--check".into(),
                },
                suspects: vec![p],
            },
            EventKind::Proxy {
                change: Change::Present,
                proxy: crate::ProxySetting {
                    scope: Default::default(),
                    kind: crate::ProxyKind::Script,
                    value: "http://127.0.0.1:9/a.pac".into(),
                    local_program: Some(WinPath::new(r"C:\Users\user\app.exe")),
                },
                suspects: vec![p],
            },
        ];
        for (i, kind) in kinds.into_iter().enumerate() {
            let ev = Event {
                at: Timestamp(1_700_000_000_000 + i as i64),
                kind,
            };
            let back: Event = serde_json::from_str(&serde_json::to_string(&ev).unwrap()).unwrap();
            assert_eq!(back, ev);
        }
    }

    #[test]
    fn omitted_fields_are_none_and_skipped_when_written() {
        let json = r#"{"at":1700000000000,"kind":{"type":"process_started","process":{"pid":10,"started":1700000000000}}}"#;
        let ev: Event = serde_json::from_str(json).unwrap();
        assert_eq!(
            ev.kind,
            EventKind::ProcessStarted {
                process: key(10, 1_700_000_000_000),
                parent: None,
                image: None,
                command_line: None,
            }
        );
        let written = serde_json::to_string(&ev).unwrap();
        assert!(
            !written.contains("parent")
                && !written.contains("image")
                && !written.contains("command_line")
        );
    }

    #[test]
    fn same_pid_with_different_start_time_is_distinct() {
        assert_ne!(key(500, 1_700_000_000_000), key(500, 1_700_000_005_000));
    }

    #[test]
    fn win_path_from_wide_and_comparisons() {
        let clean =
            WinPath::from_wide(&r"C:\Users\user\app.exe".encode_utf16().collect::<Vec<_>>());
        assert!(!clean.lossy && clean.text == r"C:\Users\user\app.exe");

        let lossy =
            WinPath::from_wide(&[b'C' as u16, b':' as u16, b'\\' as u16, 0xD800, b'a' as u16]);
        assert!(lossy.lossy && lossy.text == "C:\\\u{FFFD}a");

        let p = WinPath::new(r"C:\Users\Üser\App\tool.exe");
        assert_eq!(p.file_name(), Some("tool.exe"));
        assert_eq!(
            WinPath::new("C:/Windows/cmd.exe").file_name(),
            Some("cmd.exe")
        );
        assert_eq!(WinPath::new(r"C:\").file_name(), None);
        assert_eq!(WinPath::new(r"\\server\share").file_name(), None);
        assert_eq!(
            WinPath::new(r"\\server\share\a.exe").file_name(),
            Some("a.exe")
        );

        assert!(p.starts_with_folder(r"C:\Users") && p.starts_with_folder("c:/users/üser/"));
        assert!(p.starts_with_folder(r"C:\") && !p.starts_with_folder(""));
        assert!(!WinPath::new(r"C:\Users2\a.exe").starts_with_folder(r"C:\Users"));
        assert!(!WinPath::new(r"C:rel.exe").starts_with_folder(r"C:\"));
        assert_eq!(p, WinPath::new("c:/users/üser/app/TOOL.EXE"));
    }
}
