//! The words about decisions, one JSON file per language, and those the terminal uses for the
//! same things.

use std::sync::OnceLock;

use serde::Deserialize;
use tripwarden_explain::Language;

/// Declares groups of texts that accept exactly the listed entries.
macro_rules! declare_texts {
    ($($name:ident { $($field:ident: $type:ty),+ $(,)? })+) => {$(
        #[derive(Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(crate) struct $name {
            $(pub(crate) $field: $type,)+
        }
    )+};
}

pub(crate) use declare_texts;

declare_texts! {
    Words {
        lines: Lines,
        marks: Marks,
        odd_names: OddNames,
        asked: Asked,
        buttons: Buttons,
        details: Details,
        putting_back: PuttingBack,
        warnings: Warnings,
        settings: Settings,
        refused: Refused,
        errors: Errors,
        failures: Failures,
        ended: Ended,
    }
    Counted { one: String, many: String }
    Lines {
        terminate: String,
        quarantine: String,
        remove_autostart: String,
        remove_exclusion: String,
        enable_defender: String,
        proxy_left: String,
        proxy_left_at_start: String,
        scope_file: String,
        scope_folder: String,
        scope_autostart: String,
        scope_exclusion: String,
        scope_extension: String,
        scope_proxy: String,
        scope_hosts: String,
        scope_shortcut: String,
        path: String,
        file: String,
        seen_as: String,
        folder: String,
        sha256: String,
        unreadable: String,
        unreadable_moved: String,
        command: String,
        command_missing: String,
        characters: Counted,
        entry: String,
        place: String,
        run_key: String,
        startup_folder: String,
        scheduled_task: String,
        service: String,
        wmi_subscription: String,
        winlogon: String,
        starts: String,
        excluded_path: String,
        excluded_extension: String,
        excluded_process: String,
        extension_policy: String,
        extension_registry: String,
        extension_file: String,
        proxy_server: String,
        proxy_script: String,
        served_by: String,
        served_by_nobody: String,
        applies_to: String,
        whole_pc: String,
        one_user: String,
        hosts: String,
        hosts_line: String,
        shortcut: String,
        shortcut_target: String,
        arguments: String,
        lossy: String,
        unknown: String,
        unknown_time: String,
    }
    Marks { spaces: Counted, left_out: String }
    OddNames {
        careful: String,
        in_a_row: String,
        at_an_end: String,
        like_a_space: String,
        hidden: String,
        looks_like: String,
        ends: String,
        ends_program: String,
        folder: String,
    }
    Asked {
        changed: String,
        act: Counted,
        dismiss: String,
        ignore: String,
        unignore: String,
        undo: Counted,
        restore: String,
        delete: String,
        turn_on: String,
        turn_off: String,
        impossible: String,
    }
    Buttons {
        act: Counted,
        dismiss: String,
        ignore: String,
        unignore: String,
        undo: Counted,
        restore: String,
        delete: String,
        turn_on: String,
        turn_off: String,
        cancel: String,
        close: String,
    }
    Details {
        happened: String,
        real_path: String,
        stale: String,
        stale_too_large: String,
        stale_held: String,
        stale_unreadable: String,
        size: String,
        bytes: Counted,
        held_since: String,
        can_undo: String,
        delete: String,
        undo_terminate: String,
        undo_quarantine: String,
        undo_autostart: String,
        undo_exclusion: String,
        undo_defender: String,
        undone_already: String,
        undo_never: String,
    }
    PuttingBack {
        terminate: String,
        quarantine: String,
        autostart: String,
        exclusion: String,
        defender: String,
    }
    Warnings {
        unsaved: String,
        dismiss: String,
        ignore: String,
        ignore_closes: String,
        undo: String,
        undo_partly: Counted,
        restore: String,
        delete: String,
        observe_only_off: String,
    }
    Settings {
        observe_only: String,
        observe_only_on: String,
        observe_only_off: String,
        script_logging: String,
        script_logging_on: String,
        script_logging_off: String,
        hash_lists: String,
        hash_lists_on: String,
        hash_lists_off: String,
        yara_rules: String,
        yara_rules_on: String,
        yara_rules_off: String,
    }
    Refused {
        missing: String,
        closed: String,
        observe_only: String,
        no_such_choice: String,
        nothing_to_undo: String,
        cannot_ignore: String,
        cannot_ignore_folder: String,
        already_on: String,
        already_off: String,
        unexpected: String,
    }
    Errors {
        changed: String,
        not_found: String,
        not_authorized: String,
        invalid_request: String,
        observe_only: String,
        busy: String,
        action_running: String,
        others_check: String,
        storage_full: String,
        too_large: String,
        internal: String,
    }
    Failures {
        already_gone: String,
        changed: String,
        refused: String,
        refused_by_defender: String,
        redirected: String,
        managed: String,
        not_allowed: String,
        other: String,
    }
    Ended {
        all_done: String,
        not_all_done: String,
        nothing_done: String,
        not_known: String,
        not_shown: String,
        nothing_shown: String,
        look_first: String,
        no_answer: String,
        unreadable: String,
        step_done: String,
        step_already_gone: String,
        step_failed: String,
        step_not_known: String,
        step_undone: String,
        step_not_undone: String,
        step: String,
        missing: Counted,
        dismissed: String,
        ignored: String,
        unignored: String,
        restored: String,
        not_restored: String,
        deleted: String,
        turned_on: String,
        turned_off: String,
    }
}

const ITALIAN: &str = include_str!("../texts/decisions.it.json");
const ENGLISH: &str = include_str!("../texts/decisions.en.json");
const TERMINAL: &str = include_str!("../texts/terminal.en.json");

impl Counted {
    pub(crate) fn of(&self, count: u64) -> String {
        let template = if count == 1 { &self.one } else { &self.many };
        fill(template, &[("count", &count.to_string())])
    }
}

/// The words of a language. The tests parse every embedded file, so the empty fallback is never
/// seen.
pub(crate) fn words(language: Language) -> &'static Words {
    static PARSED: [OnceLock<Words>; 2] = [OnceLock::new(), OnceLock::new()];
    let (slot, json) = match language {
        Language::Italian => (&PARSED[0], ITALIAN),
        Language::English => (&PARSED[1], ENGLISH),
    };
    slot.get_or_init(|| serde_json::from_str(json).unwrap_or_default())
}

/// The words of the terminal, which speaks only English.
pub(crate) fn terminal() -> &'static Lines {
    static PARSED: OnceLock<Lines> = OnceLock::new();
    PARSED.get_or_init(|| serde_json::from_str(TERMINAL).unwrap_or_default())
}

/// Puts each value where its `{name}` is. The template is read once, so what a value holds is
/// never expanded.
pub(crate) fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        let found = after.split_once('}').and_then(|(name, tail)| {
            let (_, value) = values.iter().find(|(known, _)| *known == name)?;
            Some((value, tail))
        });
        match found {
            Some((value, tail)) => {
                out.push_str(value);
                rest = tail;
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;

    use super::*;

    /// Each entry, by its path, with the `{names}` it holds.
    fn entries(path: &str, value: &Value, out: &mut BTreeMap<String, Vec<String>>) {
        if let Value::Object(map) = value {
            for (key, inner) in map {
                entries(&format!("{path}.{key}"), inner, out);
            }
            return;
        }
        let text = value.as_str().unwrap();
        assert!(!text.trim().is_empty(), "{path}");
        assert!(!text.contains("  "), "{path}");
        let names = text.split('{').skip(1);
        let mut names: Vec<String> = names
            .map(|part| part.split_once('}').unwrap().0.to_owned())
            .collect();
        names.sort();
        out.insert(path.to_owned(), names);
    }

    /// Every text of a file, none of them empty.
    pub(crate) fn read(json: &str) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        entries("", &serde_json::from_str(json).unwrap(), &mut out);
        out
    }

    #[test]
    fn every_file_has_exactly_the_words_used() {
        for json in [ITALIAN, ENGLISH] {
            serde_json::from_str::<Words>(json).unwrap();
        }
        serde_json::from_str::<Lines>(TERMINAL).unwrap();
    }

    #[test]
    fn both_languages_have_the_same_placeholders() {
        assert_eq!(read(ITALIAN), read(ENGLISH));
    }

    #[test]
    fn the_terminal_has_the_placeholders_of_the_window() {
        let window = read(ENGLISH);
        for (path, names) in read(TERMINAL) {
            assert_eq!(window.get(&format!(".lines{path}")), Some(&names), "{path}");
        }
    }

    #[test]
    fn a_value_is_never_expanded() {
        let out = fill("{a} and {b} and {c} {", &[("a", "{b}"), ("b", "two {a}")]);
        assert_eq!(out, "{b} and two {a} and {c} {");
    }
}
