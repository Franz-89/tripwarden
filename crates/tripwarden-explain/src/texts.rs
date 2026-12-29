//! The wording, one JSON file per language, embedded in the program.

use std::sync::OnceLock;

use serde::Deserialize;

use crate::explain::Language;
use crate::redact::Placeholders;

/// Declares groups of texts that accept exactly the listed entries.
macro_rules! texts {
    ($($name:ident { $($field:ident: $type:ty),+ $(,)? })+) => {$(
        #[derive(Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(crate) struct $name {
            $(pub(crate) $field: $type,)+
        }
    )+};
}

texts! {
    Texts {
        levels: Levels,
        placeholders: Placeholders,
        time: Time,
        joining: Joining,
        clues: Clues,
        actions: Actions,
        details: Details,
        request: Request,
    }
    Request {
        role: String,
        task: String,
        warning: String,
        redacted: String,
        begin: String,
        end: String,
        closing: String,
    }
    Levels { info: String, review: String, high: String }
    Counted { one: String, many: String }
    Time {
        today: String,
        yesterday: String,
        date: String,
        seconds: Counted,
        minutes: Counted,
        hours: Counted,
        days: Counted,
    }
    Joining {
        right_after: String,
        later: String,
        also: String,
        more_clues: Counted,
        suspected: String,
        found_by_check: String,
    }
    Clues {
        unknown_program: String,
        unknown_threat: String,
        defender_off: String,
        exclusion_path_added: String,
        exclusion_path_present: String,
        exclusion_extension_added: String,
        exclusion_extension_present: String,
        exclusion_process_added: String,
        exclusion_process_present: String,
        known_malware: String,
        known_malware_named: String,
        system_name_imitation: String,
        document_spawns_interpreter: String,
        autostart_hidden_added: String,
        autostart_hidden_present: String,
        autostart_address_added: String,
        autostart_address_present: String,
        autostart_unsigned_added: String,
        autostart_unsigned_present: String,
        abused_windows_tool: String,
        suspicious_powershell: String,
        suspicious_powershell_from: String,
        yara_match: String,
        unsigned_unusual_folder: String,
        unexamined_program: String,
        unexamined_autostart_added: String,
        unexamined_autostart_present: String,
        recurring_detection: String,
        extension_policy_added: String,
        extension_policy_present: String,
        extension_outside_added: String,
        extension_outside_present: String,
        proxy_server_added: String,
        proxy_server_present: String,
        proxy_script_added: String,
        proxy_script_present: String,
        hosts_redirect_added: String,
        hosts_redirect_present: String,
        hosts_blocked_added: String,
        hosts_blocked_present: String,
        hosts_too_large: String,
        hosts_held: String,
        hosts_unreadable: String,
        folder_too_full: String,
        folder_held: String,
        folder_unreadable: String,
        shortcut_option_added: String,
        shortcut_option_present: String,
        shortcut_address_added: String,
        shortcut_address_present: String,
        findings_flood: String,
    }
    Actions {
        proxy_left: String,
        proxy_left_at_start: String,
        terminate: String,
        quarantine: String,
        quarantine_unread: String,
        remove_autostart: String,
        remove_exclusion: String,
        enable_defender: String,
    }
    Details {
        program: String,
        program_suspected: String,
        file: String,
        folder: String,
        path: String,
        command: String,
        command_omitted: String,
        process: String,
        parent: String,
        signature: String,
        signature_microsoft: String,
        signature_trusted: String,
        signature_invalid: String,
        signature_unsigned: String,
        hash: String,
        real_path: String,
        unreadable_now: String,
        unreadable_now_too_large: String,
        unreadable_now_held: String,
        unreadable_now_failed: String,
        from_internet: String,
        hidden: String,
        yes: String,
        no: String,
        unknown: String,
        applies_to: String,
        whole_pc: String,
        one_user: String,
        altered_path: String,
        autostart: String,
        autostart_place: String,
        autostart_target: String,
        place_run_key: String,
        place_startup_folder: String,
        place_scheduled_task: String,
        place_service: String,
        place_wmi_subscription: String,
        place_winlogon: String,
        exclusion: String,
        source: String,
        yara_rule: String,
        threat: String,
        extension: String,
        browser: String,
        identifier: String,
        installed_by: String,
        source_policy: String,
        source_registry: String,
        source_file: String,
        update_address: String,
        proxy: String,
        proxy_kind: String,
        proxy_server: String,
        proxy_script: String,
        proxy_value: String,
        served_by: String,
        hosts_line: String,
        host_name: String,
        sent_to: String,
        shortcut: String,
        shortcut_file: String,
        omitted: Counted,
    }
}

const ITALIAN: &str = include_str!("../texts/it.json");
const ENGLISH: &str = include_str!("../texts/en.json");

impl Counted {
    pub(crate) fn of(&self, count: u64) -> String {
        let template = if count == 1 { &self.one } else { &self.many };
        fill(template, &[("count", &count.to_string())])
    }
}

/// The texts of a language. The tests parse both embedded files, so the empty
/// fallback is never seen.
pub(crate) fn texts(language: Language) -> &'static Texts {
    static PARSED: [OnceLock<Texts>; 2] = [OnceLock::new(), OnceLock::new()];
    let (slot, json) = match language {
        Language::Italian => (&PARSED[0], ITALIAN),
        Language::English => (&PARSED[1], ENGLISH),
    };
    slot.get_or_init(|| serde_json::from_str(json).unwrap_or_default())
}

/// Puts each value where its `{name}` is. The template is read once, so what a
/// value holds is never expanded.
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
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;

    use super::*;

    #[test]
    fn both_languages_parse() {
        for json in [ITALIAN, ENGLISH] {
            serde_json::from_str::<Texts>(json).unwrap();
        }
    }

    /// Each entry, by its path, with the `{names}` it holds.
    fn entries(path: &str, value: &Value, out: &mut BTreeMap<String, Vec<String>>) {
        if let Value::Object(map) = value {
            for (key, inner) in map {
                entries(&format!("{path}.{key}"), inner, out);
            }
        } else {
            let mut names: Vec<String> = value
                .as_str()
                .unwrap()
                .split('{')
                .skip(1)
                .filter_map(|part| part.split_once('}'))
                .map(|(name, _)| name.to_string())
                .collect();
            names.sort();
            out.insert(path.to_string(), names);
        }
    }

    #[test]
    fn both_languages_have_the_same_placeholders() {
        let [italian, english] = [ITALIAN, ENGLISH].map(|json| {
            let mut out = BTreeMap::new();
            entries("", &serde_json::from_str(json).unwrap(), &mut out);
            out
        });
        assert_eq!(italian, english);
    }

    #[test]
    fn a_value_is_never_expanded() {
        let out = fill("{a} and {b} and {c} {", &[("a", "{b}"), ("b", "two {a}")]);
        assert_eq!(out, "{b} and two {a} and {c} {");
    }
}
