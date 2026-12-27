//! Analysis of one file content.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::event::WinPath;
use tripwarden_core::file::{AnalysisOutcome, FileAnalysis, Sha256, YaraMatch};
use tripwarden_core::finding::Weight;
use yara_x::{MetaValue, ScanError, Scanner};

use crate::rules::Rules;

/// Larger contents are not analyzed.
pub const MAX_FILE_BYTES: u64 = 64 << 20;
/// Longest time given to the rules for one content. The engine checks the time once a second and
/// cannot interrupt every operation, so a caller that needs a hard limit must add its own.
pub const MAX_SCAN_TIME: Duration = Duration::from_secs(10);

/// Most matches reported for one content.
const MAX_MATCHES: usize = 100;
/// Bounds the memory that a content built to match everywhere can take. Published rules count up
/// to 50,000 occurrences of a string (`#a > 50000`), so the limit stays above that.
const MAX_MATCHES_PER_PATTERN: usize = 100_000;
/// A rule whose `score` metadata reaches this value is a medium clue; any other is a weak one.
const MEDIUM_SCORE: f64 = 75.0;
/// Longest rule author reported, in characters.
const MAX_AUTHOR_CHARS: usize = 200;

/// Compares `content` with `rules`. `path` only labels the result. Matches are not known malware:
/// `known` is always `None`.
pub fn analyze(rules: &Rules, path: WinPath, content: &[u8]) -> FileAnalysis {
    analyze_within(rules, path, content, MAX_FILE_BYTES, MAX_SCAN_TIME)
}

/// The result for a content over [`MAX_FILE_BYTES`], for a caller that did not keep it.
pub fn too_large(path: WinPath) -> FileAnalysis {
    FileAnalysis {
        path,
        sha256: None,
        outcome: not_analyzed("The file is too large to analyze."),
        known: None,
    }
}

fn not_analyzed(reason: &str) -> AnalysisOutcome {
    AnalysisOutcome::NotAnalyzed {
        reason: reason.into(),
    }
}

fn analyze_within(
    rules: &Rules,
    path: WinPath,
    content: &[u8],
    max_bytes: u64,
    max_time: Duration,
) -> FileAnalysis {
    if content.len() as u64 > max_bytes {
        return too_large(path);
    }
    FileAnalysis {
        path,
        sha256: Some(Sha256(Hasher::digest(content).into())),
        outcome: outcome_of(|| scan(rules, content, max_time)),
        known: None,
    }
}

fn scan(rules: &Rules, content: &[u8], max_time: Duration) -> Result<Vec<YaraMatch>, ScanError> {
    // Without a `console_log` callback the engine discards what rules print.
    let mut scanner = Scanner::new(&rules.0);
    // Fast scan stops at the first occurrence of the strings that conditions never count or
    // locate, which changes no verdict.
    scanner
        .set_timeout(max_time)
        .fast_scan(true)
        .max_matches_per_pattern(MAX_MATCHES_PER_PATTERN);
    let results = scanner.scan(content)?;
    let mut matches: Vec<YaraMatch> = results
        .matching_rules()
        .map(|rule| YaraMatch {
            rule: rule.identifier().to_owned(),
            weight: weight(rule.metadata()),
            author: author(rule.metadata()),
        })
        .collect();
    matches.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.rule.cmp(&b.rule)));
    matches.truncate(MAX_MATCHES);
    Ok(matches)
}

fn weight<'a>(mut metadata: impl Iterator<Item = (&'a str, MetaValue<'a>)>) -> Weight {
    let score = metadata
        .find(|(name, _)| *name == "score")
        .and_then(|(_, value)| match value {
            MetaValue::Integer(number) => Some(number as f64),
            MetaValue::Float(number) => Some(number),
            MetaValue::String(text) => text.trim().parse().ok(),
            _ => None,
        });
    if score.is_some_and(|score| score >= MEDIUM_SCORE) {
        Weight::Medium
    } else {
        Weight::Weak
    }
}

/// The first `author` metadata that is a text with something in it; a rule can repeat the entry.
/// Control characters inside the name are kept, as in other names: whoever displays it escapes
/// them.
fn author<'a>(mut metadata: impl Iterator<Item = (&'a str, MetaValue<'a>)>) -> Option<String> {
    metadata.find_map(|(name, value)| {
        let text = match value {
            MetaValue::String(text) if name == "author" => text.into(),
            // A text with escapes that are not UTF-8 still names somebody.
            MetaValue::Bytes(bytes) if name == "author" => String::from_utf8_lossy(bytes),
            _ => return None,
        };
        let text = text.trim();
        (!text.is_empty()).then(|| text.chars().take(MAX_AUTHOR_CHARS).collect())
    })
}

/// Turns a failed or panicking scan into `NotAnalyzed`.
fn outcome_of(scan: impl FnOnce() -> Result<Vec<YaraMatch>, ScanError>) -> AnalysisOutcome {
    // The reasons are fixed sentences: an engine error or panic message could quote the content.
    match catch_unwind(AssertUnwindSafe(scan)) {
        Ok(Ok(yara)) => AnalysisOutcome::Completed { yara },
        Ok(Err(ScanError::Timeout)) => not_analyzed("The analysis took too long."),
        Ok(Err(_)) => not_analyzed("The rules engine could not analyze the file."),
        Err(_) => not_analyzed("The rules engine failed while analyzing the file."),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::compile;

    fn rules(source: &str) -> Rules {
        let compiled = compile([source]);
        assert_eq!(compiled.rejected, Vec::<String>::new());
        compiled.rules
    }

    fn run(rules: &Rules, content: &[u8]) -> FileAnalysis {
        analyze(rules, WinPath::new(r"C:\sample.bin"), content)
    }

    fn matches(analysis: &FileAnalysis) -> Vec<(&str, Weight)> {
        match &analysis.outcome {
            AnalysisOutcome::Completed { yara } => yara
                .iter()
                .map(|found| (found.rule.as_str(), found.weight))
                .collect(),
            AnalysisOutcome::NotAnalyzed { reason } => panic!("not analyzed: {reason}"),
        }
    }

    fn reason(analysis: &FileAnalysis) -> &str {
        match &analysis.outcome {
            AnalysisOutcome::NotAnalyzed { reason } => reason,
            AnalysisOutcome::Completed { .. } => panic!("completed"),
        }
    }

    fn digest(content: &[u8]) -> Option<Sha256> {
        Some(Sha256(Hasher::digest(content).into()))
    }

    #[test]
    fn empty_content_is_analyzed() {
        let rules = rules("rule empty { condition: filesize == 0 }");
        let analysis = run(&rules, b"");
        assert_eq!(matches(&analysis), [("empty", Weight::Weak)]);
        assert_eq!(analysis.sha256, digest(b""));
        assert_eq!(analysis.path, WinPath::new(r"C:\sample.bin"));
        assert_eq!(analysis.known, None);
    }

    #[test]
    fn content_over_the_limit_is_not_analyzed_and_not_hashed() {
        let rules = rules("rule always { condition: true }");
        let analysis = run(&rules, &vec![0; MAX_FILE_BYTES as usize + 1]);
        assert_eq!(analysis.sha256, None);
        assert_eq!(
            analysis,
            too_large(WinPath::new(r"C:\sample.bin")),
            "same answer with or without the content"
        );
        assert!(reason(&analysis).contains("too large"));

        let small =
            |content: &[u8]| analyze_within(&rules, WinPath::new("a"), content, 4, MAX_SCAN_TIME);
        assert_eq!(matches(&small(b"1234")).len(), 1);
        assert!(reason(&small(b"12345")).contains("too large"));
    }

    #[test]
    fn weight_comes_from_the_score() {
        let cases = [
            ("below", "score = 74", Weight::Weak),
            ("exact", "score = 75", Weight::Medium),
            ("above", "score = 100", Weight::Medium),
            ("negative", "score = -80", Weight::Weak),
            ("decimal", "score = 75.0", Weight::Medium),
            ("low_decimal", "score = 74.9", Weight::Weak),
            ("text", r#"score = "80""#, Weight::Medium),
            ("words", r#"score = "high""#, Weight::Weak),
            ("boolean", "score = true", Weight::Weak),
            ("missing", r#"author = "test""#, Weight::Weak),
        ];
        for (name, meta, weight) in cases {
            let rules = rules(&format!("rule {name} {{ meta: {meta} condition: true }}"));
            assert_eq!(matches(&run(&rules, b"x")), [(name, weight)]);
        }
    }

    #[test]
    fn author_comes_from_the_metadata() {
        let long = "è".repeat(201);
        let cut = "è".repeat(200);
        let cases = [
            (r#"author = "Ann Example""#.to_owned(), Some("Ann Example")),
            (r#"author = "  Ann \t""#.to_owned(), Some("Ann")),
            (format!(r#"author = "{long}""#), Some(cut.as_str())),
            (r#"author = "Ann\nBo""#.to_owned(), Some("Ann\nBo")),
            (r#"author = "Ren\xe9""#.to_owned(), Some("Ren\u{fffd}")),
            (r#"author = "" author = "Bo""#.to_owned(), Some("Bo")),
            (r#"author = "Ann" author = "Bo""#.to_owned(), Some("Ann")),
            (r#"author = " \t ""#.to_owned(), None),
            ("author = 7".to_owned(), None),
            ("author = true".to_owned(), None),
            ("score = 80".to_owned(), None),
        ];
        for (meta, author) in cases {
            let rules = rules(&format!("rule r {{ meta: {meta} condition: true }}"));
            let AnalysisOutcome::Completed { yara } = run(&rules, b"x").outcome else {
                panic!("not analyzed: {meta}");
            };
            assert_eq!(yara[0].author.as_deref(), author, "{meta}");
        }
    }

    #[test]
    fn matches_are_ordered_limited_and_without_private_rules() {
        let mut source: String = (0..150)
            .map(|i| format!("rule w{i:03} {{ condition: true }}\n"))
            .collect();
        source.push_str("rule zz { meta: score = 90 condition: true }\n");
        source.push_str("private rule hidden { meta: score = 90 condition: true }\n");
        let rules = rules(&source);
        let analysis = run(&rules, b"x");
        let found = matches(&analysis);
        assert_eq!(found.len(), MAX_MATCHES);
        assert_eq!(found[0], ("zz", Weight::Medium));
        assert_eq!(found[1], ("w000", Weight::Weak));
        assert_eq!(found[99], ("w098", Weight::Weak));
    }

    #[test]
    fn large_counts_still_hold_and_console_output_is_ignored() {
        let rules = rules(
            r#"import "console"
               rule many { strings: $a = "ab" condition: #a > 50000 }
               rule talks { condition: console.log("inert") }"#,
        );
        let analysis = run(&rules, &b"ab".repeat(60_000));
        assert_eq!(
            matches(&analysis),
            [("many", Weight::Weak), ("talks", Weight::Weak)]
        );
    }

    #[test]
    fn slow_rule_ends_as_not_analyzed() {
        let rules = rules(
            "rule slow { condition: for any i in (0..filesize) : (
                 for any j in (0..filesize) : (uint8(i) + uint8(j) == 1000)) }",
        );
        let content = vec![1; 1 << 20];
        let started = Instant::now();
        let analysis = analyze_within(
            &rules,
            WinPath::new("a"),
            &content,
            MAX_FILE_BYTES,
            Duration::from_secs(1),
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(reason(&analysis).contains("too long"));
        assert_eq!(analysis.sha256, digest(&content));
    }

    #[test]
    fn failures_and_panics_are_never_a_clean_result() {
        let failed = outcome_of(|| Err(ScanError::Timeout));
        assert!(matches!(failed, AnalysisOutcome::NotAnalyzed { .. }));
        let failed = outcome_of(|| {
            Err(ScanError::UnknownModule {
                module: "from the content".into(),
            })
        });
        assert_eq!(
            failed,
            AnalysisOutcome::NotAnalyzed {
                reason: "The rules engine could not analyze the file.".into()
            }
        );
        let panicked = outcome_of(|| panic!("boom"));
        assert!(matches!(panicked, AnalysisOutcome::NotAnalyzed { .. }));
    }

    /// Rules that make the engine read the structure of executables.
    fn structure_rules() -> Rules {
        rules(
            r#"import "pe"
               import "elf"
               import "dotnet"
               import "math"
               rule always { condition: true }
               rule pe_parts { condition: for any s in pe.sections :
                   (math.entropy(s.raw_data_offset, s.raw_data_size) > 7.9) }
               rule pe_names { condition: pe.imports("a.invalid", "b") or pe.exports("c")
                   or pe.number_of_resources > 0 }
               rule net { condition: dotnet.number_of_streams > 0 or dotnet.number_of_classes > 0 }
               rule elf_parts { condition: elf.number_of_sections > 0 or elf.number_of_segments > 0 }"#,
        )
    }

    fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
        bytes[at..at + value.len()].copy_from_slice(value);
    }

    const PE_HEADER: usize = 0x40;
    const OPTIONAL_HEADER: usize = PE_HEADER + 24;
    const SECTION_HEADER: usize = OPTIONAL_HEADER + 0xe0;

    /// A small PE image with one section.
    fn minimal_pe() -> Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        put(&mut pe, 0, b"MZ");
        put(&mut pe, 0x3c, &(PE_HEADER as u32).to_le_bytes());
        put(&mut pe, PE_HEADER, b"PE\0\0");
        put(&mut pe, PE_HEADER + 4, &0x14cu16.to_le_bytes());
        put(&mut pe, PE_HEADER + 6, &1u16.to_le_bytes());
        put(&mut pe, PE_HEADER + 20, &0xe0u16.to_le_bytes());
        put(&mut pe, PE_HEADER + 22, &0x102u16.to_le_bytes());
        put(&mut pe, OPTIONAL_HEADER, &0x10bu16.to_le_bytes());
        put(&mut pe, OPTIONAL_HEADER + 32, &0x1000u32.to_le_bytes());
        put(&mut pe, OPTIONAL_HEADER + 36, &0x200u32.to_le_bytes());
        put(&mut pe, OPTIONAL_HEADER + 92, &16u32.to_le_bytes());
        put(&mut pe, SECTION_HEADER, b".text");
        for (field, value) in [(8, 0x200u32), (12, 0x1000), (16, 0x200), (20, 0x200)] {
            put(&mut pe, SECTION_HEADER + field, &value.to_le_bytes());
        }
        pe
    }

    #[test]
    fn inconsistent_executable_headers_are_analyzed() {
        let rules = structure_rules();
        let mut cases = vec![("valid", minimal_pe())];

        let mut beyond = minimal_pe();
        put(&mut beyond, 0x3c, &u32::MAX.to_le_bytes());
        cases.push(("header beyond the end", beyond));

        let mut sections = minimal_pe();
        put(&mut sections, PE_HEADER + 6, &u16::MAX.to_le_bytes());
        put(&mut sections, SECTION_HEADER + 16, &u32::MAX.to_le_bytes());
        put(&mut sections, SECTION_HEADER + 20, &u32::MAX.to_le_bytes());
        cases.push(("huge section counts", sections));

        cases.push((
            "truncated optional header",
            minimal_pe()[..OPTIONAL_HEADER + 10].to_vec(),
        ));

        // Data directory 14 announces .NET metadata that is nonsense.
        let mut dotnet = minimal_pe();
        put(
            &mut dotnet,
            OPTIONAL_HEADER + 96 + 14 * 8,
            &0x1000u32.to_le_bytes(),
        );
        put(
            &mut dotnet,
            OPTIONAL_HEADER + 96 + 14 * 8 + 4,
            &72u32.to_le_bytes(),
        );
        put(&mut dotnet, 0x200, &[0xff; 0x200]);
        put(&mut dotnet, 0x200 + 8, &0x1048u32.to_le_bytes());
        put(&mut dotnet, 0x248, b"BSJB");
        cases.push(("broken .NET directory", dotnet));

        let mut elf = vec![0xff; 256];
        put(&mut elf, 0, b"\x7fELF\x02\x01\x01");
        cases.push(("ELF with huge offsets", elf.clone()));
        cases.push(("truncated ELF", elf[..20].to_vec()));

        for (name, content) in cases {
            let analysis = run(&rules, &content);
            assert!(
                matches(&analysis).contains(&("always", Weight::Weak)),
                "{name}"
            );
        }
    }

    #[test]
    fn mutated_executable_headers_never_escape_as_a_panic() {
        let rules = structure_rules();
        let base = minimal_pe();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };
        for round in 0..3000 {
            let mut content = base.clone();
            for _ in 0..1 + next() % 8 {
                let at = next() % (SECTION_HEADER + 40);
                let value = [0, 0xff, 0x7f, 0x80, next() as u8][next() % 5];
                let end = at + 1 + next() % 4;
                content[at..end].fill(value);
            }
            if round % 7 == 0 {
                content.truncate(next() % content.len());
            }
            let analysis = run(&rules, &content);
            assert_eq!(analysis.sha256, digest(&content), "round {round}");
            match analysis.outcome {
                AnalysisOutcome::Completed { yara } => {
                    assert!(
                        yara.iter().any(|found| found.rule == "always"),
                        "round {round}"
                    );
                }
                AnalysisOutcome::NotAnalyzed { reason } => panic!("round {round}: {reason}"),
            }
        }
    }
}
