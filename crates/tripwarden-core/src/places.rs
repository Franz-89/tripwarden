//! Other places where a program can settle: what the collector reads there.
//!
//! The engine bounds the length of every text, so the collector sends what it read.

use serde::{Deserialize, Serialize};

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
