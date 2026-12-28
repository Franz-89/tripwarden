//! Command lines that the rules cut when memory is short, and that the store still has whole.

use tripwarden_core::Finding;
use tripwarden_rules::{is_excerpt, may_be_excerpt};

use crate::Core;

impl Core {
    /// Puts back in a new version of a finding the whole command lines that its last version
    /// has, where the rules have only an excerpt by now: the new one would replace them.
    pub(crate) fn keep_whole_lines(&self, finding: &mut Finding) {
        // The store is read only for these: lines cut for their length alone are longer.
        let cut = |line: &Option<String>| line.as_deref().is_some_and(may_be_excerpt);
        if !finding
            .programs
            .iter()
            .any(|program| cut(&program.command_line))
        {
            return;
        }
        let Ok(Some(saved)) = self.archive.finding(finding.id) else {
            return;
        };
        for program in &mut finding.programs {
            let known = saved.finding.programs.iter();
            let whole = known
                .filter(|known| known.process == program.process)
                .find_map(|known| Some((known.command_line.as_ref()?, known.command_omitted)));
            if let (Some(line), Some((whole, omitted))) = (&mut program.command_line, whole)
                && is_excerpt(line, whole)
            {
                line.clone_from(whole);
                program.command_omitted = omitted;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tripwarden_core::{
        Clue, Finding, Level, ProcessKey, Program, RuleId, Subject, Timestamp, Weight,
    };

    use crate::tests::{at, open};

    fn finding(lines: &[(u32, &str)], clues: usize) -> Finding {
        let process = |pid| ProcessKey {
            pid,
            started: Timestamp(1),
        };
        Finding {
            id: 1,
            level: Level::High,
            clues: (0..clues)
                .map(|index| Clue {
                    rule: RuleId::SuspiciousPowershell,
                    weight: Weight::Strong,
                    at: at(0),
                    subject: Subject::Process(process(10)),
                    detail: Some(index.to_string()),
                    change: None,
                })
                .collect(),
            programs: lines
                .iter()
                .map(|&(pid, line)| Program {
                    command_omitted: 0,
                    process: process(pid),
                    parent: None,
                    image: None,
                    command_line: Some(line.into()),
                    facts: None,
                    suspected: false,
                })
                .collect(),
            files: Vec::new(),
            actions: Vec::new(),
            proxy_programs: Vec::new(),
            supersedes: Vec::new(),
        }
    }

    #[test]
    fn a_line_cut_later_does_not_replace_the_whole_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open(dir.path(), at(0));
        let whole = format!("powershell {} -c iex", "a".repeat(1_000));
        let short = format!("powershell {} … {} -c iex", "a".repeat(149), "a".repeat(57));
        // The whole one was itself too long to keep all of it.
        let numbered = |mut finding: Finding, omitted: &[u32]| {
            for (program, &omitted) in finding.programs.iter_mut().zip(omitted) {
                program.command_omitted = omitted;
            }
            finding
        };
        assert!(tripwarden_rules::is_excerpt(&short, &whole));
        core.accept(
            numbered(finding(&[(10, &whole), (11, "x")], 1), &[70, 0]),
            at(1),
            &mut Vec::new(),
        );
        // Another program with the same excerpt was never seen whole, and one line is another.
        let other = "run … now";
        let new = finding(&[(10, &short), (11, other), (12, &short)], 2);
        core.accept(numbered(new, &[864, 5, 794]), at(2), &mut Vec::new());
        let saved = core.archive.finding(1).unwrap().unwrap().finding;
        let lines: Vec<_> = saved
            .programs
            .iter()
            .map(|program| program.command_line.as_deref().unwrap())
            .collect();
        assert_eq!(lines, [whole.as_str(), other, short.as_str()]);
        let omitted: Vec<_> = saved.programs.iter().map(|p| p.command_omitted).collect();
        assert_eq!(omitted, [70, 5, 794]);
        assert_eq!(saved.clues.len(), 2);
    }
}
