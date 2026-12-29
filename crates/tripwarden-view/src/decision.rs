//! What the user can decide, as numbers and fixed words.

use tripwarden_protocol::{IgnoreTarget, Setting};

/// Something that only an administrator may have done, before it is confirmed.
///
/// It names nothing but numbers that the service knows. Positions count from 0, as in the
/// protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Runs these actions of a finding; `revision` is the version the user saw.
    Act {
        finding: u64,
        revision: u64,
        actions: Vec<u32>,
    },
    /// Closes a finding without doing anything.
    Dismiss {
        finding: u64,
        revision: u64,
    },
    /// Never tells again about what a clue of a finding is about.
    Ignore {
        finding: u64,
        revision: u64,
        clue: u32,
        target: IgnoreTarget,
    },
    /// Takes an item out of what is ignored.
    Unignore {
        item: u64,
    },
    /// Undoes these steps of a run.
    Undo {
        run: u64,
        steps: Vec<u32>,
    },
    /// Puts a file back from the quarantine.
    Restore {
        item: u64,
    },
    /// Deletes a file in quarantine for good.
    Delete {
        item: u64,
    },
    Set(Setting),
}

impl Decision {
    /// The most actions or steps in one decision. Windows takes about 2,000 characters for a
    /// program started with other rights, and these always fit.
    pub const MAX_POSITIONS: usize = 150;

    /// The arguments that ask another program for this decision: a fixed word, then numbers.
    /// Positions count from 1 there, as the terminal prints them, each once and in order.
    ///
    /// [`from_args`](Self::from_args) refuses them when there are no positions, or more than
    /// [`MAX_POSITIONS`](Self::MAX_POSITIONS).
    ///
    /// ```
    /// use tripwarden_view::Decision;
    ///
    /// let decision = Decision::Act { finding: 12, revision: 7, actions: vec![0, 1] };
    /// assert_eq!(decision.to_args(), ["act", "12", "7", "1,2"]);
    /// assert_eq!(Decision::from_args(&decision.to_args()), Some(decision));
    /// ```
    pub fn to_args(&self) -> Vec<String> {
        let (word, rest) = match self {
            Self::Act {
                finding,
                revision,
                actions,
            } => (
                "act",
                vec![finding.to_string(), revision.to_string(), listed(actions)],
            ),
            Self::Dismiss { finding, revision } => {
                ("dismiss", vec![finding.to_string(), revision.to_string()])
            }
            Self::Ignore {
                finding,
                revision,
                clue,
                target,
            } => {
                let target = match target {
                    IgnoreTarget::Item => "item",
                    IgnoreTarget::Folder => "folder",
                };
                let clue = listed(&[*clue]);
                let numbers = [finding.to_string(), revision.to_string(), clue];
                ("ignore", [&numbers[..], &[target.to_owned()]].concat())
            }
            Self::Unignore { item } => ("unignore", vec![item.to_string()]),
            Self::Undo { run, steps } => ("undo", vec![run.to_string(), listed(steps)]),
            Self::Restore { item } => ("restore", vec![item.to_string()]),
            Self::Delete { item } => ("delete", vec![item.to_string()]),
            Self::Set(setting) => {
                let (name, on) = match setting {
                    Setting::ObserveOnly(on) => ("observe-only", on),
                    Setting::FullScriptLogging(on) => ("full-script-logging", on),
                    Setting::HashLists(on) => ("hash-lists", on),
                    Setting::YaraRules(on) => ("yara-rules", on),
                };
                let on = if *on { "on" } else { "off" };
                ("set", vec![name.to_owned(), on.to_owned()])
            }
        };
        let mut args = vec![word.to_owned()];
        args.extend(rest);
        args
    }

    /// The decision that these arguments ask for; `None` for anything that
    /// [`to_args`](Self::to_args) would not have written, down to a zero in front of a number.
    pub fn from_args(args: &[String]) -> Option<Self> {
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        let number = |word: &str| word.parse::<u64>().ok();
        let decision = match words.as_slice() {
            ["act", finding, revision, actions] => Self::Act {
                finding: number(finding)?,
                revision: number(revision)?,
                actions: positions(actions)?,
            },
            ["dismiss", finding, revision] => Self::Dismiss {
                finding: number(finding)?,
                revision: number(revision)?,
            },
            ["ignore", finding, revision, clue, target] => Self::Ignore {
                finding: number(finding)?,
                revision: number(revision)?,
                clue: position(clue)?,
                target: match *target {
                    "item" => IgnoreTarget::Item,
                    "folder" => IgnoreTarget::Folder,
                    _ => return None,
                },
            },
            ["unignore", item] => Self::Unignore {
                item: number(item)?,
            },
            ["undo", run, steps] => Self::Undo {
                run: number(run)?,
                steps: positions(steps)?,
            },
            ["restore", item] => Self::Restore {
                item: number(item)?,
            },
            ["delete", item] => Self::Delete {
                item: number(item)?,
            },
            ["set", name, on] => {
                let on = match *on {
                    "on" => true,
                    "off" => false,
                    _ => return None,
                };
                Self::Set(match *name {
                    "observe-only" => Setting::ObserveOnly(on),
                    "full-script-logging" => Setting::FullScriptLogging(on),
                    "hash-lists" => Setting::HashLists(on),
                    "yara-rules" => Setting::YaraRules(on),
                    _ => return None,
                })
            }
            _ => return None,
        };
        (decision.to_args() == args).then_some(decision)
    }
}

/// Each position once, in order.
pub(crate) fn in_order(positions: &[u32]) -> Vec<u32> {
    let mut positions = positions.to_vec();
    positions.sort_unstable();
    positions.dedup();
    positions
}

fn listed(positions: &[u32]) -> String {
    let numbers = in_order(positions).into_iter();
    let numbers: Vec<String> = numbers
        .map(|position| (u64::from(position) + 1).to_string())
        .collect();
    numbers.join(",")
}

fn positions(list: &str) -> Option<Vec<u32>> {
    let some = list.split(',').take(Decision::MAX_POSITIONS + 1);
    let positions: Vec<u32> = some.map(position).collect::<Option<_>>()?;
    (positions.len() <= Decision::MAX_POSITIONS).then_some(positions)
}

fn position(number: &str) -> Option<u32> {
    u32::try_from(number.parse::<u64>().ok()?.checked_sub(1)?).ok()
}
