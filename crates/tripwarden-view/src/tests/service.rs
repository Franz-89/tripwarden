//! A service made up for the tests, that answers as the real one does: the same order of the
//! lists, the same pages, the same limits.

use std::collections::{BTreeMap, BTreeSet};

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Clue, ExclusionKind, FileFacts, Finding, Level,
    ProcessKey, Program, RuleId, Sha256, Signature, Subject, Timestamp, Weight, WinPath,
};
use tripwarden_protocol::{
    Caller, CheckOutcome, CheckResult, ErrorCode, FindingSummary, FindingView, IgnoredItem, News,
    Page, PageLimit, Part, QuarantinedItem, Request, Response, Run, Settings, Starter, State,
    Status, authorize,
};

type Asked = fn(&Request) -> bool;

pub struct Service {
    findings: BTreeMap<u64, FindingView>,
    last_id: u64,
    last_revision: u64,
    pub runs: Vec<Run>,
    pub quarantine: Vec<QuarantinedItem>,
    pub ignored: Vec<IgnoredItem>,
    pub settings: Settings,
    pub protecting: bool,
    pub lost_events: u64,
    pub failed_parts: Vec<Part>,
    /// The number of the check under way, and whether the user of the tests asked for it.
    pub check: Option<(u64, bool)>,
    pub last_check: Option<CheckResult>,
    pub too_soon: Option<u32>,
    checks: u64,
    /// Given instead of the answer to a request that this accepts.
    pub instead: Vec<(Asked, Response)>,
}

pub fn finding(id: u64, level: Level, clues: Vec<Clue>) -> Finding {
    Finding {
        id,
        level,
        clues,
        programs: Vec::new(),
        files: Vec::new(),
        actions: Vec::new(),
        proxy_programs: Vec::new(),
        supersedes: Vec::new(),
    }
}

pub fn exclusion(value: &str, at: i64) -> Clue {
    Clue {
        rule: RuleId::DefenderWeakened,
        weight: Weight::Strong,
        at: Timestamp(at),
        subject: Subject::Exclusion {
            kind: ExclusionKind::Extension,
            value: value.into(),
        },
        detail: None,
        change: Some(Change::Added),
    }
}

pub fn remove_exclusion(value: &str) -> Action {
    Action::RemoveExclusion {
        kind: ExclusionKind::Extension,
        value: value.into(),
    }
}

/// A program that is not signed and starts from the downloads: its file and its folder can be
/// ignored.
pub fn unsigned(finding: &mut Finding, pid: u32, path: &str, at: i64) {
    let process = ProcessKey {
        pid,
        started: Timestamp(at),
    };
    let sha256 = Sha256([7; 32]);
    let path = WinPath::new(path);
    finding.programs.push(Program {
        process,
        parent: None,
        image: Some(path.clone()),
        command_line: Some(path.text.clone()),
        command_omitted: 0,
        facts: Some(FileFacts {
            path: path.clone(),
            real_path: None,
            sha256: Some(sha256),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        }),
        suspected: false,
    });
    finding.clues.push(Clue {
        rule: RuleId::UnsignedUnusualFolder,
        weight: Weight::Weak,
        at: Timestamp(at),
        subject: Subject::Process(process),
        detail: None,
        change: None,
    });
    finding.actions.push(Action::TerminateProcess(process));
    finding.actions.push(Action::Quarantine { path, sha256 });
}

pub fn autostart(name: &str) -> AutostartEntry {
    AutostartEntry {
        kind: AutostartKind::RunKey,
        location: r"HKCU\Software\Run".into(),
        name: name.into(),
        command: "demo.exe".into(),
        target: Some(WinPath::new(r"C:\Demo\demo.exe")),
    }
}

impl Service {
    pub fn new() -> Self {
        Self {
            findings: BTreeMap::new(),
            last_id: 0,
            last_revision: 0,
            runs: Vec::new(),
            quarantine: Vec::new(),
            ignored: Vec::new(),
            settings: Settings {
                observe_only: false,
                full_script_logging: false,
                hash_lists: true,
                yara_rules: true,
            },
            protecting: true,
            lost_events: 0,
            failed_parts: Vec::new(),
            check: None,
            last_check: None,
            too_soon: None,
            checks: 0,
            instead: Vec::new(),
        }
    }

    /// A finding with one clue; its number.
    pub fn add(&mut self, level: Level, at: i64) -> u64 {
        let mut new = finding(0, level, vec![exclusion(".exe", at)]);
        new.actions.push(remove_exclusion(".exe"));
        self.add_finding(new)
    }

    pub fn add_finding(&mut self, mut new: Finding) -> u64 {
        self.last_id += 1;
        new.id = self.last_id;
        let view = FindingView {
            revision: 0,
            state: State::Open,
            finding: new,
        };
        self.findings.insert(self.last_id, view);
        self.touch(self.last_id);
        self.last_id
    }

    fn touch(&mut self, id: u64) {
        self.last_revision += 1;
        self.findings.get_mut(&id).unwrap().revision = self.last_revision;
    }

    /// Changes a finding, which gets a new revision. What the service tells of it.
    pub fn change(&mut self, id: u64, change: impl FnOnce(&mut FindingView)) -> News {
        change(self.findings.get_mut(&id).unwrap());
        self.touch(id);
        self.news(id)
    }

    pub fn close(&mut self, id: u64, state: State) -> News {
        self.change(id, |view| view.state = state)
    }

    pub fn forget(&mut self, id: u64) {
        self.findings.remove(&id);
    }

    pub fn news(&self, id: u64) -> News {
        News::Finding(self.summary(id))
    }

    pub fn summary(&self, id: u64) -> FindingSummary {
        let view = &self.findings[&id];
        let clues = &view.finding.clues;
        let none = Timestamp(0);
        let rules: BTreeSet<RuleId> = clues.iter().map(|clue| clue.rule).collect();
        FindingSummary {
            id,
            revision: view.revision,
            state: view.state,
            level: view.finding.level,
            first_at: clues.iter().map(|clue| clue.at).min().unwrap_or(none),
            last_at: clues.iter().map(|clue| clue.at).max().unwrap_or(none),
            rules: rules.into_iter().collect(),
        }
    }

    pub fn open(&self, level: Level) -> Vec<u64> {
        let open = self.findings.values();
        let open = open.filter(|view| view.state == State::Open && view.finding.level == level);
        open.map(|view| view.finding.id).collect()
    }

    /// The open ones and those set aside.
    pub fn undecided(&self, level: Level) -> Vec<u64> {
        let all = self.findings.values();
        let all = all.filter(|view| matches!(view.state, State::Open | State::SetAside));
        let all = all.filter(|view| view.finding.level == level);
        all.map(|view| view.finding.id).collect()
    }

    pub fn status(&self) -> Status {
        let count = |level| u32::try_from(self.open(level).len()).unwrap();
        Status {
            protecting: self.protecting,
            check_running: self.check.is_some(),
            open_review: count(Level::Review),
            open_high: count(Level::High),
            lost_events: self.lost_events,
            failed_parts: self.failed_parts.clone(),
            settings: self.settings,
        }
    }

    pub fn begin_check(&mut self, ours: bool) -> u64 {
        self.checks += 1;
        self.check = Some((self.checks, ours));
        self.checks
    }

    pub fn end_check(&mut self, outcome: CheckOutcome) -> News {
        let (number, _) = self.check.take().unwrap();
        let result = CheckResult {
            number,
            by: Starter::User,
            outcome,
            items_read: 900,
            items_not_read: 0,
            analyses_waiting: 0,
        };
        self.last_check = Some(result);
        News::CheckEnded(result)
    }

    /// The answer to a user who is not an administrator.
    pub fn answer(&mut self, request: &Request) -> Response {
        assert_eq!(authorize(request, Caller::User), Ok(()), "{request:?}");
        if let Some((_, response)) = self.instead.iter().find(|(asked, _)| asked(request)) {
            return response.clone();
        }
        match *request {
            Request::Subscribe => Response::Done,
            Request::Status => Response::Status(self.status()),
            Request::Findings { cursor, limit } => {
                let mut all: Vec<u64> = self.findings.keys().copied().collect();
                all.sort_by_key(|id| std::cmp::Reverse(self.findings[id].revision));
                let summaries = all.into_iter().map(|id| self.summary(id));
                let items = summaries.filter(|one| cursor.is_none_or(|c| one.revision < c));
                Response::Findings(Page::fill(items, limit, |one| one.revision).unwrap())
            }
            Request::Finding { id } => match self.findings.get(&id) {
                Some(view) => Response::Finding(Box::new(view.clone())),
                None => Response::Error(ErrorCode::NotFound),
            },
            Request::History { cursor, limit } => {
                Response::History(page(&self.runs, cursor, limit, |run| run.run))
            }
            Request::QuarantineList { cursor, limit } => {
                Response::QuarantineList(page(&self.quarantine, cursor, limit, |item| item.item))
            }
            Request::IgnoredItems { cursor, limit } => {
                Response::IgnoredItems(page(&self.ignored, cursor, limit, |item| item.item))
            }
            Request::LastCheck => Response::LastCheck {
                check: self.last_check,
                yours: true,
            },
            Request::StartCheck => match (self.check, self.too_soon) {
                (Some((number, yours)), _) => Response::CheckRunning {
                    number,
                    by: Starter::User,
                    yours,
                },
                (None, Some(seconds)) => Response::CheckTooSoon { seconds },
                (None, None) => Response::CheckStarted {
                    number: self.begin_check(true),
                },
            },
            Request::StopCheck => self.stop_check(None),
            Request::StopCheckNumber { number } => self.stop_check(Some(number)),
            _ => panic!("the model has no use for {request:?}"),
        }
    }

    fn stop_check(&self, number: Option<u64>) -> Response {
        let under_way = self.check.map(|(number, _)| number);
        if number.is_some() && number != under_way {
            return Response::Error(ErrorCode::NotFound);
        }
        match self.check {
            Some((_, false)) => Response::Error(ErrorCode::OthersCheck),
            _ => Response::Done,
        }
    }
}

fn page<T: Clone + serde::Serialize>(
    items: &[T],
    cursor: Option<u64>,
    limit: PageLimit,
    number: impl Fn(&T) -> u64,
) -> Page<T> {
    let mut items: Vec<T> = items.to_vec();
    items.sort_by_key(|item| std::cmp::Reverse(number(item)));
    items.retain(|item| cursor.is_none_or(|cursor| number(item) < cursor));
    Page::fill(items, limit, |item| number(item)).unwrap()
}
