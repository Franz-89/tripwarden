//! The wording of the window and of the icon, one JSON file per language, embedded in the program.

use std::sync::OnceLock;

use serde::Deserialize;
use tripwarden_explain::Language;

use crate::words::{Counted, declare_texts};

declare_texts! {
    Rule { title: String, text: String, tag: String }
    Texts {
        status: Status,
        footer: Footer,
        check: Check,
        findings: Findings,
        lists: Lists,
        card: Card,
        off: Off,
        alerts: Alerts,
        rules: Rules,
        history: History,
        quarantine: Quarantine,
        ignored: Ignored,
        settings: Settings,
        tabs: Tabs,
        icon: Icon,
        labels: Labels,
    }
    Status {
        connecting: String,
        stopped: String,
        stopped_more: String,
        name_taken: String,
        name_taken_more: String,
        other_version: String,
        other_version_more: String,
        dropped: String,
        dropped_more: String,
        not_protecting: String,
        high: Counted,
        review: Counted,
        partly: String,
        events_missed: String,
        working: String,
        collector: String,
        analyzer: String,
        hash_lists: String,
        yara_rules: String,
        store: String,
        lost_events: Counted,
        observe_only: String,
        checking: String,
    }
    Footer {
        away: String,
        nothing: String,
        high: Counted,
        review: Counted,
        information: Counted,
        information_more: String,
        no_events: String,
        events: Counted,
        thousands: String,
    }
    Check {
        start: String,
        starting: String,
        running: String,
        running_unknown: String,
        stop: String,
        stopping: String,
        others: String,
        wait: String,
        wait_some: String,
        away: String,
        soon: String,
        failed: String,
        stop_failed: String,
        last_complete: String,
        last_stopped: String,
        last_incomplete: String,
        last_service: String,
        when: String,
        not_read: Counted,
        waiting: Counted,
    }
    Findings {
        none: String,
        failed: String,
        missing: String,
        unread: String,
        information: String,
        closed: String,
        or_more: String,
    }
    Lists {
        more: String,
        loading_more: String,
        rest: String,
        loading: String,
        away: String,
        failed: String,
        no_history: String,
        no_quarantine: String,
        no_ignored: String,
    }
    Card {
        high: String,
        review: String,
        info: String,
        resolved: String,
        ignored: String,
        superseded: String,
        set_aside: String,
        dismissed: String,
        unknown_rule: String,
        more_reasons: Counted,
        details: String,
        hide: String,
        timeline: String,
        reading: String,
        too_large: String,
        gone: String,
        failed: String,
        old: String,
        again: String,
        careful: String,
        possible: String,
        act_many: String,
        act_first: String,
        act_two: String,
        act_more: String,
        terminate: String,
        terminate_one: String,
        terminate_unknown: String,
        quarantine: String,
        quarantine_one: String,
        remove_autostart: String,
        remove_autostart_one: String,
        remove_exclusion: String,
        remove_exclusion_one: String,
        enable_defender: String,
        dismiss: String,
        ignore: String,
        ignore_one: String,
        ignore_folder: String,
        ignore_folder_one: String,
        told_apart: String,
        others: String,
        actions_left_out: Counted,
        clues_left_out: Counted,
    }
    Off {
        away: String,
        not_allowed: String,
        observe_only: String,
        store: String,
    }
    Alerts {
        many: Counted,
        newest: String,
    }
    Rules {
        defender_weakened: Rule,
        defender_narrow_exclusion: Rule,
        known_malware: Rule,
        system_name_imitation: Rule,
        document_spawns_interpreter: Rule,
        autostart_hidden_interpreter: Rule,
        abused_windows_tool: Rule,
        autostart_unsigned: Rule,
        suspicious_powershell: Rule,
        yara_match: Rule,
        unsigned_unusual_folder: Rule,
        recurring_detection: Rule,
        findings_flood: Rule,
        unexamined_program: Rule,
        outside_extension: Rule,
        unsigned_proxy: Rule,
        hosts_redirect: Rule,
        browser_shortcut: Rule,
        unread_hosts: Rule,
        unread_folder: Rule,
    }
    History {
        terminate_done: String,
        terminate_failed: String,
        terminate_open: String,
        quarantine_done: String,
        quarantine_failed: String,
        quarantine_open: String,
        remove_autostart_done: String,
        remove_autostart_failed: String,
        remove_autostart_open: String,
        remove_exclusion_done: String,
        remove_exclusion_failed: String,
        remove_exclusion_open: String,
        enable_defender_done: String,
        enable_defender_failed: String,
        enable_defender_open: String,
        all_done: String,
        partly_done: String,
        none_done: String,
        not_known: String,
        all_undone: String,
        partly_undone: String,
        undo: String,
        undo_first: String,
        undo_one: String,
        off_undone: String,
        off_nothing: String,
        off_closed: String,
        off_never: String,
        left_out: Counted,
    }
    Quarantine {
        size_bytes: Counted,
        decimal_mark: String,
        summary: String,
        file: String,
        path: String,
        finding: String,
        size: String,
        sha256: String,
        restore: String,
        delete: String,
    }
    Ignored {
        file: String,
        file_more: String,
        folder: String,
        folder_more: String,
        autostart: String,
        autostart_more: String,
        exclusion: String,
        exclusion_more: String,
        extension: String,
        extension_more: String,
        proxy: String,
        proxy_more: String,
        hosts: String,
        hosts_more: String,
        shortcut: String,
        shortcut_more: String,
        about: String,
        what: String,
        remove: String,
    }
    Settings {
        title: String,
        back: String,
        look: String,
        theme: String,
        theme_more: String,
        theme_system: String,
        theme_light: String,
        theme_dark: String,
        language: String,
        language_more: String,
        italian: String,
        english: String,
        protection: String,
        protection_later: String,
        observe_only_more: String,
        yara_rules_more: String,
        hash_lists_more: String,
        script_logging_more: String,
        ignored: String,
        ignored_more: String,
        show: String,
        limits: String,
        limit_late: String,
        limit_administrator: String,
        limit_backup: String,
        about: String,
        about_more: String,
    }
    Tabs {
        findings: String,
        history: String,
        quarantine: String,
    }
    Icon {
        tooltip: String,
        stopped: String,
        checking: String,
        wait: String,
    }
    Labels {
        app: String,
        menu_open: String,
        menu_check: String,
        menu_settings: String,
        menu_close: String,
        protection_goes_on: String,
        protection_is_off: String,
        protection_not_working: String,
        protection_unknown: String,
        no_window_title: String,
        no_window_text: String,
        settings: String,
        close: String,
        minimize: String,
        maximize: String,
    }
}

const ITALIAN: &str = include_str!("../texts/window.it.json");
const ENGLISH: &str = include_str!("../texts/window.en.json");

/// The texts of a language. The tests parse both embedded files, so the empty fallback is never
/// seen.
pub(crate) fn texts(language: Language) -> &'static Texts {
    static PARSED: [OnceLock<Texts>; 2] = [OnceLock::new(), OnceLock::new()];
    let (slot, json) = match language {
        Language::Italian => (&PARSED[0], ITALIAN),
        Language::English => (&PARSED[1], ENGLISH),
    };
    slot.get_or_init(|| serde_json::from_str(json).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::words::tests::read;

    #[test]
    fn both_languages_have_every_text_with_the_same_placeholders() {
        for json in [ITALIAN, ENGLISH] {
            serde_json::from_str::<Texts>(json).unwrap();
        }
        assert_eq!(read(ITALIAN), read(ENGLISH));
    }
}
