//! Other places where a program can settle: what the collector reads there.
//!
//! The engine bounds the length of every text, so the collector sends what it read.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::event::WinPath;

/// Whom a setting of Windows is for: two users of a PC have settings of their own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserScope {
    /// The whole PC: the settings of the machine, and what all users share, such as the public
    /// desktop.
    #[default]
    Machine,
    /// One user, by the identifier Windows gives (`S-1-5-21-...`). It is personal data.
    User(String),
}

/// A browser whose extensions are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    Chrome,
    Edge,
    Firefox,
}

/// Who installed an extension from outside the browser. Extensions the user added from inside the
/// browser are not reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionSource {
    /// A group policy forces it: the user cannot remove it.
    Policy,
    Registry,
    File,
}

/// A browser extension installed from outside the browser.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BrowserExtension {
    pub browser: Browser,
    pub id: String,
    pub source: ExtensionSource,
    /// Where it gets itself and its updates, when the installer says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_url: Option<String>,
    #[serde(default)]
    pub scope: UserScope,
}

/// Which of the two proxy settings of Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    /// The address of a proxy server.
    Server,
    /// The address of an automatic configuration script, which picks a proxy for each site.
    Script,
}

/// A proxy setting of Windows.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxySetting {
    pub kind: ProxyKind,
    /// As it is configured: `host:port`, a list for each protocol, or the address of a script.
    pub value: String,
    /// The program on this PC that serves it. `None` when it is elsewhere or nobody listens: the
    /// collector decides, so that no spelling of this PC's address can get past the rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_program: Option<WinPath>,
    #[serde(default)]
    pub scope: UserScope,
}

/// A line of the `hosts` file, which decides the address of a name before any server is asked.
///
/// The file can be very long: only the lines that `tripwarden_rules::hosts_entry_matters` accepts
/// are worth sending, one event for each name on them. All of those are sent: a limit on their
/// number would let many decoys hide the next one, so it is the size of the file read that the
/// collector limits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostsEntry {
    pub address: String,
    pub host: String,
}

impl HostsEntry {
    /// Whether the line only keeps the name from being reached: it sends it to this PC or nowhere.
    pub fn blocks(&self) -> bool {
        // The zone after `%` says which network card, not which address.
        let address = self.address.trim();
        let address = address
            .split_once('%')
            .map_or(address, |(address, _)| address);
        address.parse::<IpAddr>().is_ok_and(|address| {
            let address = address.to_canonical();
            address.is_loopback() || address.is_unspecified()
        })
    }
}

/// A shortcut whose program is a browser: what clicking it really starts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BrowserShortcut {
    /// The shortcut file.
    pub path: WinPath,
    pub target: WinPath,
    /// Everything after the program, as Windows gives it.
    pub arguments: String,
    #[serde(default)]
    pub scope: UserScope,
}
