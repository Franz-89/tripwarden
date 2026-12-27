//! Pure parsing, statistics and Markdown formatting of the measurements.

use std::fmt::Write as _;

/// The fields of the `tripwarden record` summary that the benchmarks report.
#[derive(Debug, PartialEq)]
pub struct Summary {
    pub received: u64,
    pub lost: u64,
    pub undecoded: u64,
    pub started: u64,
    pub without_image: u64,
    pub cpu_percent_core: f64,
    pub cpu_seconds_total: f64,
    pub peak_private_mb: f64,
    pub drain_seconds: f64,
}

pub fn parse_summary(text: &str) -> Result<Summary, String> {
    Ok(Summary {
        received: field(text, "received")?,
        lost: field(text, "lost")?,
        undecoded: field(text, "undecoded")?,
        started: field(text, "started")?,
        without_image: field(text, "started_without_image")?,
        cpu_percent_core: field(text, "cpu_percent_core")?,
        cpu_seconds_total: field(text, "cpu_seconds_total")?,
        peak_private_mb: field(text, "peak_private_mb")?,
        drain_seconds: field(text, "drain_seconds")?,
    })
}

/// Reads the first token of the `name: value` line, ignoring a trailing `%`.
fn field<T: std::str::FromStr>(text: &str, name: &str) -> Result<T, String> {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim() == name)
        .and_then(|(_, value)| value.split_whitespace().next())
        .and_then(|token| token.trim_end_matches('%').parse().ok())
        .ok_or_else(|| format!("no valid '{name}' in the tripwarden record summary"))
}

/// Median of a series; `None` when it is empty.
pub fn median(values: &[f64]) -> Option<f64> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let upper = *sorted.get(sorted.len() / 2)?;
    let lower = sorted[(sorted.len() - 1) / 2];
    Some((lower + upper) / 2.0)
}

/// `(measured - baseline) / baseline` as a percentage.
pub fn percent_diff(baseline: f64, measured: f64) -> Option<f64> {
    (baseline > 0.0).then(|| (measured - baseline) / baseline * 100.0)
}

/// Busy share of all processors between two `[idle, kernel, user]` samples of `GetSystemTimes`,
/// where kernel time includes idle time.
pub fn busy_percent(before: [u64; 3], after: [u64; 3]) -> Option<f64> {
    let [idle, kernel, user] = [0, 1, 2].map(|i| after[i].saturating_sub(before[i]));
    let total = kernel + user;
    (total > 0).then(|| total.saturating_sub(idle) as f64 / total as f64 * 100.0)
}

/// Whether the recorder runs first in this pair: every second pair, so drift favors no side.
pub fn recorder_first(pair: usize) -> bool {
    pair % 2 == 1
}

pub fn idle_report(minutes: u64, summary: &Summary, system_cpu: &[f64]) -> String {
    let without_image = if summary.started == 0 {
        0.0
    } else {
        summary.without_image as f64 / summary.started as f64 * 100.0
    };
    let system = median(system_cpu).map_or("unavailable".to_owned(), |median| {
        format!("{median:.1}% (samples: {})", system_cpu.len())
    });
    format!(
        "| Minutes | Received | Lost | Undecoded | CPU (% of 1 core) | Peak private (MB) \
         | Drain (s) | Starts without image (%) |\n\
         |---:|---:|---:|---:|---:|---:|---:|---:|\n\
         | {minutes} | {} | {} | {} | {:.2} | {:.2} | {:.2} | {without_image:.1} |\n\n\
         System CPU median: {system}\n",
        summary.received,
        summary.lost,
        summary.undecoded,
        summary.cpu_percent_core,
        summary.peak_private_mb,
        summary.drain_seconds,
    )
}

/// One build without the recorder and one with it.
pub struct Pair {
    pub without_seconds: f64,
    pub with_seconds: f64,
    pub lost: u64,
    pub recorder_cpu_seconds: f64,
}

pub fn build_report(project: &str, pairs: &[Pair]) -> Result<String, String> {
    let mut out = format!(
        "Project: {project} (runs: {} per side, after 1 warm-up)\n\n\
         | Pair | Order | Without (s) | With (s) | Events lost | Recorder CPU (s) |\n\
         |---:|---|---:|---:|---:|---:|\n",
        pairs.len()
    );
    for (index, pair) in pairs.iter().enumerate() {
        let order = if recorder_first(index) {
            "with, without"
        } else {
            "without, with"
        };
        let _ = writeln!(
            out,
            "| {} | {order} | {:.2} | {:.2} | {} | {:.2} |",
            index + 1,
            pair.without_seconds,
            pair.with_seconds,
            pair.lost,
            pair.recorder_cpu_seconds,
        );
    }

    out.push_str("\n| Side | Median (s) | Min (s) | Max (s) |\n|---|---:|---:|---:|\n");
    let mut medians = [0.0; 2];
    for (side, name) in ["Without recorder", "With recorder"].iter().enumerate() {
        let times: Vec<f64> = pairs
            .iter()
            .map(|pair| [pair.without_seconds, pair.with_seconds][side])
            .collect();
        medians[side] = median(&times).ok_or("no builds were measured")?;
        let min = times.iter().copied().fold(f64::INFINITY, f64::min);
        let max = times.iter().copied().fold(0.0, f64::max);
        let _ = writeln!(
            out,
            "| {name} | {:.2} | {min:.2} | {max:.2} |",
            medians[side]
        );
    }

    let diff = percent_diff(medians[0], medians[1]).ok_or("the baseline median is zero")?;
    let lost: u64 = pairs.iter().map(|pair| pair.lost).sum();
    let cpu: Vec<f64> = pairs.iter().map(|pair| pair.recorder_cpu_seconds).collect();
    let _ = writeln!(
        out,
        "\nDifference: {diff:+.2}%\nEvents lost: {lost}\n\
         Recorder CPU seconds: median {:.2}, total {:.2}",
        median(&cpu).unwrap_or_default(),
        cpu.iter().sum::<f64>(),
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUMMARY: &str = "\
received: 412\r
lost: 7 (etw: 2, channel: 5)\r
undecoded: 2\r
started: 200\r
started_without_image: 5 (2.5%)\r
drain_seconds: 0.35\r
cpu_percent_core: 0.30%\r
cpu_seconds_total: 0.1950\r
peak_private_mb: 14.50\r
";

    #[test]
    fn parses_the_record_summary() {
        assert_eq!(
            parse_summary(SUMMARY),
            Ok(Summary {
                received: 412,
                lost: 7,
                undecoded: 2,
                started: 200,
                without_image: 5,
                cpu_percent_core: 0.30,
                cpu_seconds_total: 0.195,
                peak_private_mb: 14.50,
                drain_seconds: 0.35,
            })
        );
        assert!(parse_summary("received: 10\n").is_err());
        assert!(parse_summary(&SUMMARY.replace("412", "nope")).is_err());
    }

    #[test]
    fn computes_median_difference_busy_share_and_order() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[9.0, 1.0, 5.0]), Some(5.0));
        assert_eq!(median(&[10.0, 2.0, 8.0, 4.0]), Some(6.0));
        assert_eq!(percent_diff(100.0, 102.5), Some(2.5));
        assert_eq!(percent_diff(0.0, 1.0), None);
        let before = [1000, 1000, 0];
        assert_eq!(busy_percent(before, [1450, 1500, 100]), Some(25.0));
        assert_eq!(busy_percent(before, before), None);
        assert_eq!([0, 1, 2, 3].map(recorder_first), [false, true, false, true]);
    }

    #[test]
    fn formats_both_reports() {
        let summary = parse_summary(SUMMARY).expect("parse summary");
        let idle = idle_report(1, &summary, &[3.0, 5.0, 4.0]);
        assert!(idle.contains("| 1 | 412 | 7 | 2 | 0.30 | 14.50 | 0.35 | 2.5 |"));
        assert!(idle.contains("System CPU median: 4.0% (samples: 3)"));

        let pair = |without_seconds, with_seconds, lost, recorder_cpu_seconds| Pair {
            without_seconds,
            with_seconds,
            lost,
            recorder_cpu_seconds,
        };
        let pairs = [pair(10.0, 10.2, 0, 0.4), pair(10.4, 10.5, 1, 0.5)];
        let build = build_report("demo", &pairs).expect("format build");
        for line in [
            "| 2 | with, without | 10.40 | 10.50 | 1 | 0.50 |",
            "| Without recorder | 10.20 | 10.00 | 10.40 |",
            "| With recorder | 10.35 | 10.20 | 10.50 |",
            "Difference: +1.47%",
            "Events lost: 1",
            "Recorder CPU seconds: median 0.45, total 0.90",
        ] {
            assert!(build.contains(line), "missing {line}");
        }
        assert!(build_report("demo", &[]).is_err());
    }
}
