//! The words for a person, one copy for this library and for `tripwarden`.

use tripwarden_protocol::FindingSummary;

/// The line of a finding in a list and in `watch`, without its end.
pub fn finding_line(finding: &FindingSummary) -> String {
    let rules: Vec<String> = finding
        .rules
        .iter()
        .map(|rule| format!("{rule:?}"))
        .collect();
    format!(
        "{}\t{:?}\t{:?}\t{}\t{}",
        finding.id,
        finding.level,
        finding.state,
        finding.last_at.utc_text(),
        rules.join(", ")
    )
}
