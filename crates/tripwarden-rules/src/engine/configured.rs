//! Events about the other places where a program can settle. Like an exclusion, each is
//! something configured: listed at every start, changed, removed.

use tripwarden_core::{BrowserExtension, Change, ProcessKey, RuleId, Subject};

use super::{Entry, RulesEngine, Setting, shorten_to};
use crate::places::extension_weight;

/// Longest identifier of an extension. Those of the stores are 32 to about 80 characters.
const MAX_ID_CHARS: usize = 128;
/// Longest address, value or argument list kept of what was configured.
pub(super) const MAX_VALUE_CHARS: usize = 2_048;

impl RulesEngine {
    pub(super) fn extension(
        &mut self,
        at: i64,
        change: Change,
        extension: &BrowserExtension,
        managed: Option<bool>,
        suspects: &[ProcessKey],
    ) {
        // Judged on the whole address, before it is shortened.
        let weight = extension_weight(extension, managed);
        let extension = BrowserExtension {
            id: shorten_to(&extension.id, MAX_ID_CHARS),
            update_url: extension
                .update_url
                .as_deref()
                .map(|url| shorten_to(url, MAX_VALUE_CHARS)),
            ..*extension
        };
        let setting = Setting::extension(&extension);
        if change == Change::Removed {
            self.setting_removed(&setting);
            return;
        }
        let Some(weight) = weight else {
            return;
        };
        let subject = Subject::Extension(extension);
        let mut entry = Entry::new(RuleId::OutsideExtension, at, subject);
        entry.clue.weight = weight;
        self.raise_configured(setting, change, entry, suspects);
    }

    fn raise_configured(
        &mut self,
        setting: Setting,
        change: Change,
        mut entry: Entry,
        suspects: &[ProcessKey],
    ) {
        entry.clue.change = Some(change);
        entry.suspects = self.mention_all(suspects);
        self.raise_for_setting(setting, change, entry);
    }

    /// Whether the finding says something else about the same place, as after a change.
    pub(super) fn says_otherwise(&self, id: u64, setting: &Setting, subject: &Subject) -> bool {
        // Elsewhere the place is the whole content, and another spelling is not another thing.
        matches!(setting, Setting::Extension(..))
            && self.groups.get(&id).is_some_and(|group| {
                group.entries.iter().any(|entry| {
                    entry.clue.subject != *subject
                        && Setting::of(&entry.clue).as_ref() == Some(setting)
                })
            })
    }
}

impl Setting {
    pub(crate) fn extension(extension: &BrowserExtension) -> Self {
        Self::Extension(
            extension.browser,
            extension.id.to_lowercase(),
            extension.source,
        )
    }
}
