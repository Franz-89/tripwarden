//! The other places where a program can settle: browser extensions installed from outside,
//! proxies, the hosts file and the shortcuts of the browsers. Everything read there is written
//! by others: it is bounded, and only read.

mod extensions;
mod hosts;
pub(crate) mod lnk;
mod proxy;
#[cfg(windows)]
mod reader;
mod shortcuts;
#[cfg_attr(not(windows), allow(dead_code))]
mod worker;

use std::collections::HashSet;
use std::hash::Hash;

use tripwarden_core::{
    BrowserExtension, BrowserShortcut, Change, ExtensionSource, HostsEntry, ProxyKind,
    ProxySetting, UserScope,
};
use tripwarden_rules::hosts_entry_site;

#[cfg(windows)]
pub(crate) use reader::{
    Applied, GIVE_UP, MAX_USERS, Places, Reading, Request, SLOW_READINGS, awake, read, thread_cpu,
    user_scope,
};
#[cfg(windows)]
pub(crate) use worker::{Answer, Worker};

/// One of the places, read on its own.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    Extensions,
    Proxy,
    Hosts,
    Shortcuts,
}

/// Something found in one of the places.
pub(crate) trait Found: Clone + Eq + Hash {
    /// What the rules take for one setting: a removal takes all that shares it.
    type Key: Eq + Hash;
    fn key(&self) -> Self::Key;
    fn scope(&self) -> UserScope;
    /// Whether this is `old` with only something else to know about it, so that nothing was
    /// removed or added.
    fn says_more_of(&self, _old: &Self) -> bool {
        false
    }
}

impl Found for BrowserExtension {
    type Key = (tripwarden_core::Browser, String, ExtensionSource, UserScope);
    fn key(&self) -> Self::Key {
        (self.browser, self.id.clone(), self.source, self.scope())
    }
    fn scope(&self) -> UserScope {
        self.scope.clone()
    }
}

impl Found for ProxySetting {
    type Key = (ProxyKind, UserScope);
    fn key(&self) -> Self::Key {
        (self.kind, self.scope())
    }
    fn scope(&self) -> UserScope {
        self.scope.clone()
    }
    /// The program that serves it can start and stop on its own: the service and the rules
    /// take what is said of it again as the same setting.
    fn says_more_of(&self, old: &Self) -> bool {
        (self.kind, &self.value, &self.scope) == (old.kind, &old.value, &old.scope)
    }
}

impl Found for HostsEntry {
    /// The listed site and whether the line only blocks it: the rules take back both together.
    /// Without a listed site, the last two labels of the name.
    type Key = String;
    fn key(&self) -> String {
        if let Some(site) = hosts_entry_site(self) {
            return format!("{site} {}", self.blocks());
        }
        let host = self.host.trim_end_matches('.').to_ascii_lowercase();
        let start = host.rmatch_indices('.').nth(1).map_or(0, |(at, _)| at + 1);
        host[start..].to_owned()
    }
    fn scope(&self) -> UserScope {
        UserScope::Machine
    }
}

impl Found for BrowserShortcut {
    type Key = (String, UserScope);
    fn key(&self) -> Self::Key {
        (self.path.text.to_lowercase(), self.scope())
    }
    fn scope(&self) -> UserScope {
        self.scope.clone()
    }
}

/// What was last seen of one place.
#[derive(Debug)]
pub(crate) struct Known<T> {
    items: Vec<T>,
    /// Whose settings have been read at least once: what a user has at their first reading was
    /// there before.
    scopes: HashSet<UserScope>,
    read: bool,
}

impl<T> Default for Known<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            scopes: HashSet::new(),
            read: false,
        }
    }
}

impl<T: Found> Known<T> {
    pub(crate) fn items(&self) -> &[T] {
        &self.items
    }

    /// Makes the next reading of `scope` a first one, for settings that are looked for in
    /// other places than before.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn unread(&mut self, scope: &UserScope) {
        self.scopes.remove(scope);
    }

    /// Drops what `gone` accepts without telling it.
    pub(crate) fn forget(&mut self, gone: impl Fn(&T) -> bool) {
        self.items.retain(|item| !gone(item));
    }

    /// Forgets the scopes that are no longer there, and tells what they had as removed.
    pub(crate) fn keep_scopes(&mut self, there: impl Fn(&UserScope) -> bool) -> Vec<(Change, T)> {
        self.scopes.retain(&there);
        let (kept, gone) = std::mem::take(&mut self.items)
            .into_iter()
            .partition(|item| there(&item.scope()));
        self.items = kept;
        let gone: Vec<T> = gone;
        gone.into_iter()
            .map(|item| (Change::Removed, item))
            .collect()
    }

    /// Takes a reading of the settings of `scopes`, without repetitions of what is in it. What
    /// `frozen` accepts could not be read and stays, as does all of the other scopes.
    pub(crate) fn update(
        &mut self,
        mut fresh: Vec<T>,
        scopes: &[UserScope],
        frozen: impl Fn(&T) -> bool,
    ) -> Vec<(Change, T)> {
        let mut seen = HashSet::new();
        fresh.retain(|item| seen.insert(item.clone()));
        let read: HashSet<&UserScope> = scopes.iter().collect();
        let keys: HashSet<T::Key> = fresh.iter().map(Found::key).collect();
        let kept: Vec<T> = self
            .items
            .iter()
            .filter(|item| {
                !seen.contains(item)
                    && (!read.contains(&item.scope())
                        // What was read again under the same setting replaces it.
                        || (frozen(item) && !keys.contains(&item.key())))
            })
            .cloned()
            .collect();
        let before: HashSet<&T> = self.items.iter().collect();
        let after: HashSet<&T> = seen.iter().chain(&kept).collect();
        let gone: Vec<&T> = self
            .items
            .iter()
            .filter(|item| !after.contains(item))
            .collect();
        let mut changes: Vec<(Change, T)> = gone
            .iter()
            .filter(|old| !fresh.iter().any(|item| item.says_more_of(old)))
            .map(|&item| (Change::Removed, item.clone()))
            .collect();
        let removed: HashSet<T::Key> = changes.iter().map(|(_, item)| item.key()).collect();
        for item in &fresh {
            if !before.contains(item) {
                let new_here = !self.read || !self.scopes.contains(&item.scope());
                let change = if new_here || gone.iter().any(|old| item.says_more_of(old)) {
                    Change::Present
                } else {
                    Change::Added
                };
                changes.push((change, item.clone()));
            }
        }
        // A removal took all of its setting with it: what is left of it is said again.
        for item in kept.iter().chain(&fresh) {
            if before.contains(item) && removed.contains(&item.key()) {
                changes.push((Change::Added, item.clone()));
            }
        }
        self.scopes.extend(scopes.iter().cloned());
        self.read = true;
        self.items = kept;
        self.items.extend(fresh);
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(address: &str, host: &str) -> HostsEntry {
        HostsEntry {
            address: address.to_owned(),
            host: host.to_owned(),
        }
    }

    fn proxy(value: &str, user: &str) -> ProxySetting {
        ProxySetting {
            kind: ProxyKind::Server,
            value: value.to_owned(),
            local_program: None,
            scope: UserScope::User(user.to_owned()),
        }
    }

    #[test]
    fn present_at_first_then_removed_before_added() {
        let user = [UserScope::User("S-1".to_owned())];
        let mut known = Known::default();
        let (old, new) = (proxy("a:1", "S-1"), proxy("b:2", "S-1"));
        assert_eq!(
            known.update(vec![old.clone(), old.clone()], &user, |_| false),
            [(Change::Present, old.clone())]
        );
        assert_eq!(
            known.update(vec![new.clone()], &user, |_| false),
            [(Change::Removed, old), (Change::Added, new.clone())]
        );
        assert_eq!(known.update(vec![new.clone()], &user, |_| false), []);
        // Not read: a hive that is not loaded, or a key that failed.
        assert_eq!(known.update(Vec::new(), &[], |_| false), []);
        assert_eq!(known.update(Vec::new(), &user, |_| true), []);
        assert_eq!(
            known.update(Vec::new(), &user, |_| false),
            [(Change::Removed, new)]
        );
    }

    #[test]
    fn a_proxy_that_only_changes_program_is_still_the_same_setting() {
        let user = [UserScope::User("S-1".to_owned())];
        let served = |program: Option<&str>| ProxySetting {
            local_program: program.map(tripwarden_core::WinPath::new),
            ..proxy("a:1", "S-1")
        };
        let mut known = Known::default();
        known.update(vec![served(None)], &user, |_| false);
        for program in [Some(r"C:\a.exe"), Some(r"C:\b.exe"), None] {
            assert_eq!(
                known.update(vec![served(program)], &user, |_| false),
                [(Change::Present, served(program))]
            );
        }
    }

    #[test]
    fn what_a_user_has_when_first_read_was_there_before() {
        let mut known = Known::default();
        known.update(Vec::<ProxySetting>::new(), &[], |_| false);
        let theirs = proxy("a:1", "S-2");
        let scopes = [theirs.scope.clone()];
        assert_eq!(
            known.update(vec![theirs.clone()], &scopes, |_| false),
            [(Change::Present, theirs)]
        );
    }

    #[test]
    fn a_user_who_is_gone_is_forgotten() {
        let theirs = proxy("a:1", "S-2");
        let scopes = [theirs.scope.clone()];
        let mut known = Known::default();
        known.update(vec![theirs.clone()], &scopes, |_| false);
        assert_eq!(known.keep_scopes(|_| true), []);
        assert_eq!(
            known.keep_scopes(|_| false),
            [(Change::Removed, theirs.clone())]
        );
        assert_eq!(
            known.update(vec![theirs.clone()], &scopes, |_| false),
            [(Change::Present, theirs)]
        );
    }

    #[test]
    fn a_removed_line_is_followed_by_the_others_of_its_site() {
        let machine = [UserScope::Machine];
        let [a, b, other] = [
            line("1.2.3.4", "a.example.com"),
            line("1.2.3.4", "B.Example.com."),
            line("1.2.3.4", "example.org"),
        ];
        let mut known = Known::default();
        known.update(vec![a.clone(), b.clone(), other.clone()], &machine, |_| {
            false
        });
        assert_eq!(
            known.update(vec![b.clone(), other], &machine, |_| false),
            [(Change::Removed, a), (Change::Added, b)]
        );
    }

    #[test]
    fn a_frozen_setting_that_was_read_again_keeps_only_what_was_read() {
        let user = [UserScope::User("S-1".to_owned())];
        let mut known = Known::default();
        let (old, new) = (proxy("a:1", "S-1"), proxy("b:2", "S-1"));
        known.update(vec![old], &user, |_| false);
        known.update(vec![new.clone()], &user, |_| true);
        assert_eq!(known.items(), [new]);
    }
}
