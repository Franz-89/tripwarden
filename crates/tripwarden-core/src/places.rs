//! Other places where a program can settle: what the collector reads there.
//!
//! The engine bounds the length of every text, so the collector sends what it read.

use serde::{Deserialize, Serialize};

use crate::event::WinPath;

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
}
