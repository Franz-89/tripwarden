//! Events about the other places where a program can settle. Like an exclusion, each is
//! something configured: listed at every start, changed, removed.

use std::collections::BTreeSet;

use sha2::Digest;
use tripwarden_core::{
    Action, BrowserExtension, BrowserShortcut, Change, ExtensionSource, Finding, HostsEntry,
    ProcessKey, ProxySetting, RuleId, Sha256, Subject, Unexamined, UserScope, Weight, WinPath,
};

use super::{
    Entry, MINUTE, RulesEngine, Setting, is_unexamined, is_unsigned, shorten_to, signature,
};
use crate::places::{extension_weight, hosts_site, listed_sites, normal_host, shortcut_reason};

/// Longest identifier of an extension. Those of the stores are 32 to about 80 characters.
const MAX_ID_CHARS: usize = 128;
/// Longest identifier of a user. Those of Windows have at most 184 characters.
const MAX_USER_CHARS: usize = 200;
/// Longest reason a clue names: an option or an address.
const MAX_REASON_CHARS: usize = 200;
/// Longest address of a line of the `hosts` file: the longest IPv6 one, with its zone.
const MAX_ADDRESS_CHARS: usize = 64;
/// Longest address, value or argument list kept of what was configured.
pub(super) const MAX_VALUE_CHARS: usize = 2_048;
/// Proxy settings remembered for the facts about their program to arrive: Windows has one of each
/// kind for each user.
const MAX_PROXIES: usize = 64;
/// Open findings about one address of a proxy, each of a program of which nothing else is known.
/// Whoever can start programs chooses how many serve it in turn.
const MAX_PORT_FINDINGS: usize = 4;
/// Failed readings of the `hosts` file, each a minute or more after the one counted before, from
/// which holding it weighs more. Whoever only has it open for a moment is gone by the next one,
/// and a jump of the clock adds one reading, not the time it spans.
const HELD_READINGS: u32 = 5;
/// How long the `hosts` file must be read without a failure for the count to start again: about
/// what it takes to reach [`HELD_READINGS`]. Less would let whoever lets go of the file for a
/// moment, now and then, hold it for hours without weighing more.
const READ_FOR: i64 = 5 * MINUTE;

/// Failed readings of the `hosts` file.
pub(super) struct Held {
    readings: u32,
    /// When the last one counted was made.
    last: i64,
    /// Since when the file is read again.
    read_since: Option<i64>,
}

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
            id: kept(&extension.id, MAX_ID_CHARS),
            update_url: extension
                .update_url
                .as_deref()
                .map(|url| kept(url, MAX_VALUE_CHARS)),
            scope: kept_scope(&extension.scope),
            ..*extension
        };
        let setting = Setting::extension(&extension);
        if change == Change::Removed {
            self.setting_removed(&setting);
            return;
        }
        let Some(weight) = weight else {
            // It changed into something the rules do not mind, which a policy on a PC not known
            // to be managed or not is not.
            let unknown = extension.source == ExtensionSource::Policy && managed.is_none();
            if change == Change::Added && !unknown {
                self.setting_removed(&setting);
            }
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
            scope: kept_scope(&proxy.scope),
            value: kept(&proxy.value, MAX_VALUE_CHARS),
            local_program: proxy.local_program.clone(),
            kind: proxy.kind,
        };
        let setting = Setting::proxy(&proxy);
        if change == Change::Removed {
            // The program is the one known until now: by the time of the removal nobody may be
            // listening there, or another may.
            let (gone, kept) = std::mem::take(&mut self.proxies)
                .into_iter()
                .partition::<Vec<_>, _>(|known| {
                    Setting::proxy(&known.setting).same_proxy(&setting)
                });
            self.proxies = kept;
            for known in gone {
                self.proxy_changed(known.setting.local_program.as_ref());
            }
            self.proxies_removed(|known| known.same_proxy(&setting));
            return;
        }
        self.proxy_replaced(&proxy, change);
        self.proxy_changed(proxy.local_program.as_ref());
        // Elsewhere, a proxy says nothing by itself.
        let Some(program) = proxy.local_program.clone() else {
            return;
        };
        self.proxies.push(Proxy {
            setting: proxy,
            at,
            change,
            suspects: suspects.to_vec(),
        });
        if self.proxies.len() > MAX_PROXIES {
            self.forget_one_proxy();
        }
        self.evaluate_proxies(&program);
    }

    /// Forgets what this one takes the place of: the other values of the same user and kind are
    /// no longer in force, as if removed, and setting one again is news. So is the same value
    /// served by another program, but not one listed while nobody listens there yet.
    fn proxy_replaced(&mut self, proxy: &ProxySetting, change: Change) {
        let scope = folded(&proxy.scope);
        let (gone, kept) = std::mem::take(&mut self.proxies)
            .into_iter()
            .partition::<Vec<_>, _>(|known| {
                known.setting.kind == proxy.kind && folded(&known.setting.scope) == scope
            });
        self.proxies = kept;
        for known in gone {
            self.proxy_changed(known.setting.local_program.as_ref());
        }
        let new = Setting::proxy(proxy);
        let waiting = proxy.local_program.is_none() && change == Change::Present;
        self.proxies_removed(|known| {
            matches!(known, Setting::Proxy(kind, _, other)
                if *kind == proxy.kind && *other == scope)
                && *known != new
                && !(waiting && known.same_proxy(&new))
        });
    }

    fn proxies_removed(&mut self, gone: impl Fn(&Setting) -> bool) {
        let gone: Vec<Setting> = self
            .settings
            .iter()
            .filter(|(setting, slot)| slot.change != Some(Change::Removed) && gone(setting))
            .map(|(setting, _)| setting.clone())
            .collect();
        for setting in gone {
            self.setting_removed(&setting);
        }
    }

    /// Makes room taking the oldest of the user with the most, so that no user can push out the
    /// settings of one with fewer.
    fn forget_one_proxy(&mut self) {
        let users: Vec<UserScope> = self
            .proxies
            .iter()
            .map(|known| folded(&known.setting.scope))
            .collect();
        let count = |user| users.iter().filter(|other| *other == user).count();
        let most = users.iter().map(count).max();
        if let Some(oldest) = users.iter().position(|user| Some(count(user)) == most) {
            let gone = self.proxies.remove(oldest);
            self.proxy_changed(gone.setting.local_program.as_ref());
        }
    }

    /// The findings that can propose an action on this program may now warn of something else.
    /// They are reported again only if they do.
    fn proxy_changed(&mut self, program: Option<&WinPath>) {
        let Some(program) = program else {
            return;
        };
        let running = self.member_files.get(program).into_iter().flatten();
        self.dirty.extend(running.map(|(id, _)| *id));
        self.dirty
            .extend(self.file_groups.get(program).into_iter().flatten());
        let starting = self.by_target.get(program).into_iter().flatten();
        self.dirty
            .extend(starting.filter_map(|key| self.autostarts.get(key)?.slot.group));
    }

    /// The files served by the proxies in use that the actions of a finding would stop.
    pub(super) fn proxies_broken_by(&self, finding: &Finding) -> Vec<WinPath> {
        let mut files: Vec<WinPath> = Vec::new();
        if self.proxies.is_empty() {
            return files;
        }
        let serves = |file: &&WinPath| {
            self.proxies
                .iter()
                .any(|known| known.setting.local_program.as_ref() == Some(*file))
        };
        for action in &finding.actions {
            // Looked up by its key: a finding can have a thousand processes to end.
            let file = match action {
                Action::TerminateProcess(key) => self.program_file(*key).map(|(image, _)| image),
                _ => finding.program_of(action),
            };
            if let Some(file) = file.filter(serves)
                && !files.contains(file)
            {
                files.push(file.clone());
            }
        }
        files
    }

    pub(super) fn hosts_line(
        &mut self,
        at: i64,
        change: Change,
        line: &HostsEntry,
        suspects: &[ProcessKey],
    ) {
        // One clue stands for all the lines about a site: a list of thousands of names under it
        // says no more, and cannot push the lines about other sites out of a finding.
        let Some((site, blocked)) = hosts_site(line) else {
            return;
        };
        let setting = Setting::Hosts(site, blocked);
        if change == Change::Removed {
            self.setting_removed(&setting);
            return;
        }
        let line = HostsEntry {
            address: kept(line.address.trim(), MAX_ADDRESS_CHARS),
            host: normal_host(&line.host),
        };
        let entry = Entry::new(RuleId::HostsRedirect, at, Subject::Hosts(line));
        self.raise_configured(setting, change, entry, suspects);
    }

    pub(super) fn hosts_unread(
        &mut self,
        at: i64,
        change: Change,
        reason: Unexamined,
        suspects: &[ProcessKey],
    ) {
        if change == Change::Removed {
            if let Some(held) = &mut self.hosts_held {
                held.read_since.get_or_insert(at);
            }
            self.setting_removed(&Setting::HostsUnread);
            return;
        }
        let subject = Subject::HostsUnread(reason);
        let mut entry = Entry::new(RuleId::UnreadHosts, at, subject);
        // No real list comes near the limit, while a file held or unreadable can be the doing
        // of a tool that protects it.
        // Held or unreadable for long, it is no longer a moment of whoever was looking at it.
        let readings = self.held_reading(at);
        if reason == Unexamined::TooLarge || readings >= HELD_READINGS {
            entry.clue.weight = Weight::Medium;
            self.weigh_unread_hosts();
        }
        self.raise_configured(Setting::HostsUnread, change, entry, suspects);
    }

    /// Counts a failed reading, unless it comes within a minute of the one counted before, and
    /// returns how many there were since the file was last read for a while.
    fn held_reading(&mut self, at: i64) -> u32 {
        let held = self.hosts_held.get_or_insert(Held {
            readings: 0,
            last: at.saturating_sub(MINUTE),
            read_since: None,
        });
        let read_since = held.read_since.take();
        if read_since.is_some_and(|since| at.saturating_sub(since) >= READ_FOR) {
            held.readings = 0;
        }
        if at < held.last {
            // The clock went back: the next minute starts from here.
            held.last = at;
        } else if held.readings == 0 || at.saturating_sub(held.last) >= MINUTE {
            held.readings = held.readings.saturating_add(1);
            held.last = at;
        }
        held.readings
    }

    /// The clues already in a finding take the weight too: a repetition adds nothing to them.
    fn weigh_unread_hosts(&mut self) {
        let Some(id) = self
            .settings
            .get(&Setting::HostsUnread)
            .and_then(|slot| slot.group)
        else {
            return;
        };
        let Some(group) = self.groups.get_mut(&id) else {
            return;
        };
        for entry in &mut group.entries {
            if entry.clue.rule == RuleId::UnreadHosts && entry.clue.weight != Weight::Medium {
                entry.clue.weight = Weight::Medium;
                self.dirty.insert(id);
            }
        }
    }

    pub(super) fn shortcut(
        &mut self,
        at: i64,
        change: Change,
        shortcut: &BrowserShortcut,
        suspects: &[ProcessKey],
    ) {
        let shortcut = BrowserShortcut {
            scope: kept_scope(&shortcut.scope),
            ..shortcut.clone()
        };
        let setting = Setting::shortcut(&shortcut);
        if change == Change::Removed {
            self.setting_removed(&setting);
            return;
        }
        // Judged on all the arguments, so that padding cannot push an option out of sight.
        let Some((weight, reason)) = shortcut_reason(&shortcut) else {
            if change == Change::Added {
                self.setting_removed(&setting);
            }
            return;
        };
        let shortcut = BrowserShortcut {
            arguments: kept(&shortcut.arguments, MAX_VALUE_CHARS),
            ..shortcut
        };
        let subject = Subject::Shortcut(shortcut);
        let mut entry = Entry::new(RuleId::BrowserShortcut, at, subject);
        entry.clue.weight = weight;
        entry.clue.detail = Some(shorten_to(&reason, MAX_REASON_CHARS));
        self.raise_configured(setting, change, entry, suspects);
    }

    /// The finding that already holds lines of the same kind about another site: the lines that
    /// block and those that send elsewhere make one finding each, however many the sites.
    pub(super) fn hosts_home(&self, setting: &Setting) -> Option<u64> {
        let Setting::Hosts(_, blocked) = setting else {
            return None;
        };
        listed_sites()
            .filter_map(|site| self.settings.get(&Setting::Hosts(site, *blocked))?.group)
            .find(|id| self.groups.contains_key(id))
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
        let unsigned = is_unsigned(facts);
        // A setting changed to be served by a signed program is as good as removed.
        if signature(facts).is_some() && !unsigned {
            let gone: Vec<Setting> = self
                .proxies
                .iter()
                .filter(|known| known.change == Change::Added)
                .filter(|known| known.setting.local_program.as_ref() == Some(program))
                .map(|known| Setting::proxy(&known.setting))
                .collect();
            for setting in gone {
                self.setting_removed(&setting);
            }
        }
        if !unsigned && !unexamined {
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
            if !self.is_ignored(&entry) {
                self.share_port_finding(&setting, program);
            }
            self.raise_configured(setting, change, entry, &suspects);
        }
    }

    /// Each program that serves a proxy has its own finding, so that the next one takes nothing
    /// from it. When too many are known only for that, the new program takes the place of the
    /// latest: the first stay, and so does any finding that says something else.
    fn share_port_finding(&mut self, setting: &Setting, program: &WinPath) {
        let has_one = self.proxies.iter().any(|known| {
            known.setting.local_program.as_ref() == Some(program)
                && self
                    .settings
                    .get(&Setting::proxy(&known.setting))
                    .is_some_and(|slot| self.is_open(slot.group))
        });
        if has_one {
            return;
        }
        let Setting::Proxy(_, _, user) = setting else {
            return;
        };
        // Neither the clues about another user nor one still in force can be given up.
        let given_up = |entry: &Entry| {
            matches!(&entry.clue.subject, Subject::Proxy(proxy) if folded(&proxy.scope) == *user)
                && !self.is_set(&entry.clue)
        };
        let only_past = |id: &u64| {
            let group = self.groups.get(id);
            group.is_some_and(|group| group.entries.iter().all(given_up))
        };
        let shared: BTreeSet<u64> = self
            .settings
            .iter()
            .filter(|(known, _)| known.same_proxy(setting))
            .filter_map(|(_, slot)| slot.group)
            .filter(only_past)
            .collect();
        let Some(&latest) = shared.last().filter(|_| shared.len() >= MAX_PORT_FINDINGS) else {
            return;
        };
        self.drop_clues(Some(latest), |_| true);
        for slot in self.settings.values_mut() {
            if slot.group == Some(latest) {
                slot.group = None;
            }
        }
        let slot = self.settings.entry(setting.clone()).or_default();
        slot.group = Some(latest);
        // Not said yet in that finding.
        slot.change = Some(Change::Removed);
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
        let about = || {
            let entries = self
                .groups
                .get(&id)
                .into_iter()
                .flat_map(|group| &group.entries);
            entries.filter(|entry| Setting::of(&entry.clue).as_ref() == Some(setting))
        };
        match setting {
            Setting::Extension(..)
            | Setting::Proxy(..)
            | Setting::Shortcut(..)
            | Setting::HostsUnread => about().any(|entry| entry.clue.subject != *subject),
            // One line stands for all those about a site, but not once it is ignored.
            Setting::Hosts(..) => {
                let ignores = self
                    .config
                    .ignored
                    .iter()
                    .any(|ignored| ignored.rule == RuleId::HostsRedirect);
                ignores && about().all(|entry| self.is_ignored(entry))
            }
            // Elsewhere the place is the whole content, and another spelling is nothing new.
            _ => false,
        }
    }
}

/// Shortens a text that takes part in comparisons and in what is ignored: a digest of the whole
/// keeps telling apart two texts that differ only past the cut. It ignores case, as they are
/// compared. A text that is kept whole is never this long, so the two cannot be mistaken.
fn kept(text: &str, chars: usize) -> String {
    match text.char_indices().nth(chars) {
        Some((end, _)) => {
            let digest = Sha256(sha2::Sha256::digest(text.to_lowercase()).into());
            format!("{}… sha256:{digest}", &text[..end])
        }
        None => text.to_owned(),
    }
}

fn kept_scope(scope: &UserScope) -> UserScope {
    match scope {
        UserScope::Machine => UserScope::Machine,
        UserScope::User(id) => UserScope::User(kept(id, MAX_USER_CHARS)),
    }
}

/// A user as compared: Windows ignores the case of an identifier.
fn folded(scope: &UserScope) -> UserScope {
    match scope {
        UserScope::Machine => UserScope::Machine,
        UserScope::User(id) => UserScope::User(id.to_lowercase()),
    }
}

impl Setting {
    pub(crate) fn extension(extension: &BrowserExtension) -> Self {
        Self::Extension(
            extension.browser,
            extension.id.to_lowercase(),
            extension.source,
            folded(&extension.scope),
        )
    }

    /// The text is the program that serves it, then the address: each program has clues of its
    /// own. A path has no line break, while whoever writes the address chooses all of it.
    pub(crate) fn proxy(proxy: &ProxySetting) -> Self {
        let program = proxy.local_program.as_ref().map_or("", |path| &path.text);
        let program = program.to_lowercase().replace('/', "\\");
        let text = format!("{program}\n{}", proxy.value.to_lowercase());
        Self::Proxy(proxy.kind, text, folded(&proxy.scope))
    }

    /// Whether both are the same proxy of the same user, whichever program serves it.
    fn same_proxy(&self, other: &Self) -> bool {
        fn address(text: &str) -> Option<&str> {
            Some(text.split_once('\n')?.1)
        }
        match (self, other) {
            (Self::Proxy(kind, text, scope), Self::Proxy(other_kind, other, other_scope)) => {
                kind == other_kind && scope == other_scope && address(text) == address(other)
            }
            _ => false,
        }
    }

    pub(crate) fn shortcut(shortcut: &BrowserShortcut) -> Self {
        Self::Shortcut(shortcut.path.clone(), folded(&shortcut.scope))
    }
}
