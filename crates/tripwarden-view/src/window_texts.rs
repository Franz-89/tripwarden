//! The wording of the window and of the icon, one JSON file per language, embedded in the program.

use std::sync::OnceLock;

use serde::Deserialize;
use tripwarden_explain::Language;

use crate::words::{Counted, declare_texts};

declare_texts! {
    Rule { title: String, text: String }
    Texts {
        status: Status,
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
        wait_why: String,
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
        loading: String,
        none: String,
        failed: String,
        missing: String,
        unread: String,
        information: String,
        information_more: String,
        closed: String,
        closed_more: String,
    }
    Lists {
        more: String,
        loading_more: String,
        rest: String,
        loading: String,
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
        close: String,
        reading: String,
        too_large: String,
        gone: String,
        failed: String,
        old: String,
        again: String,
        act_all: String,
        act_first: String,
        terminate: String,
        quarantine: String,
        remove_autostart: String,
        remove_exclusion: String,
        enable_defender: String,
        dismiss: String,
        ignore: String,
        ignore_folder: String,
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
        title: Counted,
        terminate: String,
        quarantine: String,
        remove_autostart: String,
        remove_exclusion: String,
        enable_defender: String,
        running: String,
        done: String,
        already_gone: String,
        changed: String,
        refused: String,
        redirected: String,
        managed: String,
        not_allowed: String,
        other: String,
        undone: String,
        undo: String,
        undo_first: String,
        undo_all: String,
        left_out: Counted,
    }
    Quarantine {
        size_bytes: Counted,
        decimal_mark: String,
        finding: String,
        altered: String,
        restore: String,
        delete: String,
    }
    Ignored {
        file: String,
        folder: String,
        autostart: String,
        exclusion_path: String,
        exclusion_extension: String,
        exclusion_process: String,
        extension: String,
        proxy: String,
        hosts: String,
        shortcut: String,
        remove: String,
    }
    Settings {
        observe_only_more: String,
        yara_rules_more: String,
        hash_lists_more: String,
        full_script_logging_more: String,
        turn_on: String,
        turn_off: String,
        limits_title: String,
        limit_late: String,
        limit_administrator: String,
        limit_backup: String,
    }
    Labels {
        app: String,
        findings: String,
        history: String,
        quarantine: String,
        ignored: String,
        settings: String,
        theme: String,
        theme_system: String,
        theme_light: String,
        theme_dark: String,
        language: String,
        italian: String,
        english: String,
        timeline: String,
        clues: String,
        actions: String,
        technical: String,
        open: String,
        quit: String,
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
