//! Remediation actions and user ignore-list entries.

use serde::{Deserialize, Serialize};

use crate::event::{AutostartEntry, ExclusionKind, ProcessKey, WinPath};
use crate::file::Sha256;
use crate::finding::RuleId;
use crate::places::{BrowserExtension, BrowserShortcut, HostsEntry, ProxySetting};

/// Tagged remediation step proposed for a finding and executed only after user confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    TerminateProcess(ProcessKey),
    /// `path` is where the file is: see [`FileFacts::on_disk`](crate::FileFacts::on_disk).
    Quarantine {
        path: WinPath,
        sha256: Sha256,
    },
    RemoveAutostart(AutostartEntry),
    RemoveExclusion {
        kind: ExclusionKind,
        value: String,
    },
    EnableDefender,
}

/// Scope of an [`IgnoreEntry`]; folder ignores never cover strong rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IgnoreScope {
    File { path: WinPath, sha256: Sha256 },
    Folder(WinPath),
    Autostart(AutostartEntry),
    Exclusion { kind: ExclusionKind, value: String },
    Extension(BrowserExtension),
    Proxy(ProxySetting),
    Hosts(HostsEntry),
    Shortcut(BrowserShortcut),
}

/// User-approved suppression of one [`RuleId`] within an [`IgnoreScope`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IgnoreEntry {
    pub rule: RuleId,
    pub scope: IgnoreScope,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AutostartKind, Timestamp};

    #[test]
    fn action_and_ignore_entries_round_trip() {
        let path = WinPath::new(r"C:\Users\user\a.exe");
        let actions = [
            Action::TerminateProcess(ProcessKey {
                pid: 12,
                started: Timestamp(1_700_000_000_000),
            }),
            Action::Quarantine {
                path: path.clone(),
                sha256: Sha256([0x11; 32]),
            },
            Action::RemoveAutostart(AutostartEntry {
                kind: AutostartKind::RunKey,
                location: r"HKCU\Run".into(),
                name: "Demo".into(),
                command: path.text.clone(),
                target: Some(path),
            }),
            Action::RemoveExclusion {
                kind: ExclusionKind::Extension,
                value: ".exe".into(),
            },
            Action::EnableDefender,
        ];
        for action in actions {
            let back: Action =
                serde_json::from_str(&serde_json::to_string(&action).unwrap()).unwrap();
            assert_eq!(back, action);
        }
        let scopes = [
            IgnoreScope::File {
                path: WinPath::new(r"C:\Users\user\a.exe"),
                sha256: Sha256([0x11; 32]),
            },
            IgnoreScope::Folder(WinPath::new(r"C:\Users\user\projects")),
            IgnoreScope::Autostart(AutostartEntry {
                kind: AutostartKind::ScheduledTask,
                location: r"\Demo".into(),
                name: "Demo".into(),
                command: "demo.exe".into(),
                target: None,
            }),
            IgnoreScope::Exclusion {
                kind: ExclusionKind::Path,
                value: r"C:\Users\user\projects".into(),
            },
        ];
        for scope in scopes {
            let ignore = IgnoreEntry {
                rule: RuleId::UnsignedUnusualFolder,
                scope,
            };
            let back: IgnoreEntry =
                serde_json::from_str(&serde_json::to_string(&ignore).unwrap()).unwrap();
            assert_eq!(back, ignore);
        }
    }
}
