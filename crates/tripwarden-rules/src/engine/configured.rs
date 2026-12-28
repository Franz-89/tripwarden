//! Events about the other places where a program can settle. Like an exclusion, each is
//! something configured: listed at every start, changed, removed.

use tripwarden_core::{
    BrowserExtension, Change, ProcessKey, ProxySetting, RuleId, Subject, WinPath,
};

use super::{Entry, RulesEngine, Setting, is_unexamined, is_unsigned, shorten_to};
use crate::places::extension_weight;

/// Longest identifier of an extension. Those of the stores are 32 to about 80 characters.
const MAX_ID_CHARS: usize = 128;
/// Longest address, value or argument list kept of what was configured.
pub(super) const MAX_VALUE_CHARS: usize = 2_048;
/// Proxy settings remembered for the facts about their program to arrive. Windows has few; the
/// latest are those in force.
const MAX_PROXIES: usize = 16;

/// A proxy setting served from this PC.
pub(super) struct Proxy {
    pub(super) setting: ProxySetting,
    at: i64,
    change: Change,
    suspects: Vec<ProcessKey>,
}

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

    pub(super) fn proxy(
        &mut self,
        at: i64,
        change: Change,
        proxy: &ProxySetting,
        suspects: &[ProcessKey],
    ) {
        let proxy = ProxySetting {
            value: shorten_to(&proxy.value, MAX_VALUE_CHARS),
            local_program: proxy.local_program.clone(),
            kind: proxy.kind,
        };
        let setting = Setting::proxy(&proxy);
        self.proxies
            .retain(|known| Setting::proxy(&known.setting) != setting);
        if change == Change::Removed {
            self.setting_removed(&setting);
            return;
        }
        // Elsewhere, a proxy says nothing by itself.
        let Some(program) = proxy.local_program.clone() else {
            return;
        };
        if self.proxies.len() >= MAX_PROXIES {
            self.proxies.remove(0);
        }
        self.proxies.push(Proxy {
            setting: proxy,
            at,
            change,
            suspects: suspects.to_vec(),
        });
        self.evaluate_proxies(&program);
    }

    /// Raises the clues about the proxies that a program serves, given what is known of it.
    pub(super) fn evaluate_proxies(&mut self, program: &WinPath) {
        // Findings already there say something else once more is known.
        let found: Vec<u64> = self
            .proxies
            .iter()
            .filter(|known| known.setting.local_program.as_ref() == Some(program))
            .filter_map(|known| self.settings.get(&Setting::proxy(&known.setting))?.group)
            .collect();
        for id in found {
            if self.groups.contains_key(&id) {
                self.relink(id);
            }
        }
        let facts = self.facts_of(program);
        let unexamined = is_unexamined(facts);
        if !is_unsigned(facts) && !unexamined {
            return;
        }
        let served: Vec<(i64, Change, ProxySetting, Vec<ProcessKey>)> = self
            .proxies
            .iter()
            .filter(|known| known.setting.local_program.as_ref() == Some(program))
            .map(|known| {
                let suspects = known.suspects.clone();
                (known.at, known.change, known.setting.clone(), suspects)
            })
            .collect();
        for (at, change, proxy, suspects) in served {
            let setting = Setting::proxy(&proxy);
            let mut entry = Entry::new(RuleId::UnsignedProxy, at, Subject::Proxy(proxy));
            entry.presumed = unexamined;
            self.raise_configured(setting, change, entry, &suspects);
        }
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
        matches!(setting, Setting::Extension(..) | Setting::Proxy(..))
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

    pub(crate) fn proxy(proxy: &ProxySetting) -> Self {
        Self::Proxy(proxy.kind, proxy.value.to_lowercase())
    }
}
