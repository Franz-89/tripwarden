//! A small service on a pipe of its own, about an invented PC: it answers as the real one does,
//! but only on its lists. For the tests and the examples, which are never to meet the real one.
use std::{
    collections::BTreeMap,
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
};
use tripwarden_core::Timestamp;
use tripwarden_protocol::{
    Caller, CheckOutcome, CheckResult, ErrorCode, Failure, FindingSummary, FindingView,
    IgnoredItem, News, Outcome, Page, PageLimit, QuarantinedItem, Request, Response, Run, Setting,
    Settings, Starter, State, Status, Step, UndoResult,
};
use tripwarden_win::pipe::{Handler, Limits, NewsSender, Server};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, PSID, TOKEN_QUERY, TokenOwner,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

pub mod lists;

/// The service and what it knows. It ends when this is dropped.
pub struct Pretended {
    pub name: String,
    /// Who owns the pipe: what a client is told to expect.
    pub owner: String,
    pc: Arc<Mutex<Pc>>,
    server: Option<Server>,
}

impl Pretended {
    pub fn start() -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        let mut service = Self {
            name: format!(r"\\.\pipe\tripwarden-ui-pretended-{process}-{number}"),
            owner: owner()?,
            pc: Arc::new(Mutex::new(Pc::new())),
            server: None,
        };
        service.come_back()?;
        Ok(service)
    }

    pub fn go_away(&mut self) {
        self.server = None;
        self.pc().subscribers.clear();
    }

    pub fn come_back(&mut self) -> io::Result<()> {
        let handler = Answers(Arc::clone(&self.pc));
        self.server = Some(Server::start(&self.name, handler, Limits::default())?);
        Ok(())
    }

    pub fn pc(&self) -> MutexGuard<'_, Pc> {
        lock(&self.pc)
    }
}

fn lock(pc: &Mutex<Pc>) -> MutexGuard<'_, Pc> {
    pc.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Answers(Arc<Mutex<Pc>>);

impl Handler for Answers {
    /// Whoever asks is taken for an administrator: the tests may run as anybody.
    fn handle(&self, request: &Request, _: Caller) -> Response {
        lock(&self.0).reply(request)
    }

    fn subscribed(&self, news: NewsSender) {
        lock(&self.0).subscribers.push(news);
    }
}

/// What the service knows.
pub struct Pc {
    findings: BTreeMap<u64, FindingView>,
    revision: u64,
    runs: Vec<Run>,
    quarantine: Vec<QuarantinedItem>,
    ignored: Vec<IgnoredItem>,
    settings: Settings,
    check: Option<u64>,
    last_check: Option<CheckResult>,
    subscribers: Vec<NewsSender>,
    /// Everything that was asked, in order.
    pub asked: Vec<Request>,
}

impl Pc {
    fn new() -> Self {
        let mut pc = Self {
            findings: BTreeMap::new(),
            revision: 0,
            runs: lists::runs(),
            quarantine: lists::quarantine(),
            ignored: lists::ignored(),
            settings: Settings {
                observe_only: false,
                full_script_logging: false,
                hash_lists: true,
                yara_rules: true,
            },
            check: None,
            last_check: None,
            subscribers: Vec::new(),
            asked: Vec::new(),
        };
        for (state, finding) in lists::findings() {
            let view = FindingView {
                revision: 0,
                state,
                finding,
            };
            let id = view.finding.id;
            pc.findings.insert(id, view);
            pc.touch(id);
        }
        pc
    }

    pub fn reply(&mut self, request: &Request) -> Response {
        self.asked.push(request.clone());
        self.answer(request).unwrap_or_else(Response::Error)
    }

    /// Something new about a finding: it has another version, and whoever listens is told.
    pub fn touch(&mut self, id: u64) {
        self.revision += 1;
        if let Some(view) = self.findings.get_mut(&id) {
            view.revision = self.revision;
            let news = News::Finding(summary(view));
            self.tell(&news);
        }
    }

    pub fn revision_of(&self, id: u64) -> u64 {
        self.findings.get(&id).map_or(0, |view| view.revision)
    }

    pub fn set(&mut self, setting: Setting) {
        match setting {
            Setting::ObserveOnly(on) => self.settings.observe_only = on,
            Setting::FullScriptLogging(on) => self.settings.full_script_logging = on,
            Setting::HashLists(on) => self.settings.hash_lists = on,
            Setting::YaraRules(on) => self.settings.yara_rules = on,
        }
        self.tell(&News::Status(self.status()));
    }

    fn close(&mut self, id: u64, state: State) {
        if let Some(view) = self.findings.get_mut(&id) {
            view.state = state;
        }
        self.touch(id);
        self.tell(&News::Status(self.status()));
    }

    fn tell(&mut self, news: &News) {
        self.subscribers.retain(|one| one.send(news.clone()));
    }

    fn status(&self) -> Status {
        let open = |level| {
            let all = self.findings.values();
            all.filter(|view| view.state == State::Open && view.finding.level == level)
                .count() as u32
        };
        Status {
            protecting: true,
            check_running: self.check.is_some(),
            open_review: open(tripwarden_core::Level::Review),
            open_high: open(tripwarden_core::Level::High),
            lost_events: 0,
            failed_parts: Vec::new(),
            settings: self.settings,
        }
    }

    /// The finding, when it is still the version that the user saw.
    fn seen(&self, id: u64, revision: u64) -> Result<&FindingView, ErrorCode> {
        let view = self.findings.get(&id).ok_or(ErrorCode::NotFound)?;
        if view.revision == revision {
            Ok(view)
        } else {
            Err(ErrorCode::Changed)
        }
    }

    fn answer(&mut self, request: &Request) -> Result<Response, ErrorCode> {
        Ok(match *request {
            Request::Subscribe => Response::Done,
            Request::Status => Response::Status(self.status()),
            Request::Findings { cursor, limit } => {
                let all: Vec<_> = self.findings.values().map(summary).collect();
                Response::Findings(page(&all, cursor, limit, |one| one.revision)?)
            }
            Request::Finding { id } => {
                let view = self.findings.get(&id).ok_or(ErrorCode::NotFound)?;
                Response::Finding(Box::new(view.clone()))
            }
            Request::History { cursor, limit } => {
                Response::History(page(&self.runs, cursor, limit, |run| run.run)?)
            }
            Request::QuarantineList { cursor, limit } => {
                Response::QuarantineList(page(&self.quarantine, cursor, limit, |one| one.item)?)
            }
            Request::IgnoredItems { cursor, limit } => {
                Response::IgnoredItems(page(&self.ignored, cursor, limit, |one| one.item)?)
            }
            Request::LastCheck => Response::LastCheck {
                check: self.last_check,
                yours: true,
            },
            Request::StartCheck => self.start_check(),
            Request::StopCheck | Request::StopCheckNumber { .. } => {
                self.end_check();
                Response::Done
            }
            Request::RunActions {
                finding,
                revision,
                ref actions,
            } => self.run(finding, revision, actions)?,
            Request::Dismiss { finding, revision } => {
                self.seen(finding, revision)?;
                self.close(finding, State::Dismissed);
                Response::Done
            }
            Request::AddIgnored {
                finding, revision, ..
            } => {
                self.seen(finding, revision)?;
                self.close(finding, State::Ignored);
                Response::Done
            }
            Request::Undo { run, ref steps } => {
                let mut runs = self.runs.iter_mut();
                let run = runs.find(|one| one.run == run).ok_or(ErrorCode::NotFound)?;
                let undone = steps.iter().map(|&step| UndoResult {
                    step,
                    failed: undo(run, step).err(),
                });
                Response::Undone(undone.collect())
            }
            Request::RestoreQuarantined { item } => {
                self.take_out(item)?;
                let (step, failed) = (0, None);
                Response::Undone(vec![UndoResult { step, failed }])
            }
            Request::DeleteQuarantined { item } => {
                self.take_out(item)?;
                Response::Done
            }
            Request::RemoveIgnored { item } => {
                self.ignored.retain(|one| one.item != item);
                Response::Done
            }
            Request::ChangeSetting(setting) => {
                self.set(setting);
                Response::Done
            }
            _ => return Err(ErrorCode::InvalidRequest),
        })
    }

    fn start_check(&mut self) -> Response {
        if let Some(number) = self.check {
            let (by, yours) = (Starter::User, true);
            return Response::CheckRunning { number, by, yours };
        }
        let number = self.last_check.map_or(1, |last| last.number + 1);
        self.check = Some(number);
        let (done, total) = (340, 900);
        self.tell(&News::CheckProgress { done, total });
        Response::CheckStarted { number }
    }

    fn end_check(&mut self) {
        let Some(number) = self.check.take() else {
            return;
        };
        let result = CheckResult {
            number,
            by: Starter::User,
            outcome: CheckOutcome::Complete,
            items_read: 900,
            items_not_read: 0,
            analyses_waiting: 0,
        };
        self.last_check = Some(result);
        self.tell(&News::CheckEnded(result));
    }

    fn run(&mut self, id: u64, revision: u64, chosen: &[u32]) -> Result<Response, ErrorCode> {
        if self.settings.observe_only {
            return Err(ErrorCode::ObserveOnly);
        }
        let actions = &self.seen(id, revision)?.finding.actions;
        let action = |&at: &u32| actions.get(at as usize).cloned();
        let actions: Option<Vec<_>> = chosen.iter().map(action).collect();
        let steps = actions.ok_or(ErrorCode::InvalidRequest)?.into_iter();
        let run = Run {
            run: self.runs.iter().map(|run| run.run).max().unwrap_or(0) + 1,
            finding: id,
            at: now(),
            steps: steps
                .map(|action| Step {
                    can_undo: lists::can_undo(&action),
                    action,
                    outcome: Some(Outcome::Done),
                    undone: false,
                })
                .collect(),
        };
        self.runs.push(run.clone());
        self.close(id, State::Resolved);
        Ok(Response::Ran(run))
    }

    fn take_out(&mut self, item: u64) -> Result<(), ErrorCode> {
        let before = self.quarantine.len();
        self.quarantine.retain(|one| one.item != item);
        if self.quarantine.len() < before {
            Ok(())
        } else {
            Err(ErrorCode::NotFound)
        }
    }
}

fn undo(run: &mut Run, step: u32) -> Result<(), Failure> {
    let step = run.steps.get_mut(step as usize);
    let step = step.filter(|step| step.can_undo && !step.undone);
    step.ok_or(Failure::NotAllowed)?.undone = true;
    Ok(())
}

fn summary(view: &FindingView) -> FindingSummary {
    let clues = &view.finding.clues;
    let mut rules: Vec<_> = clues.iter().map(|clue| clue.rule).collect();
    rules.sort();
    rules.dedup();
    let times = || clues.iter().map(|clue| clue.at);
    FindingSummary {
        id: view.finding.id,
        revision: view.revision,
        state: view.state,
        level: view.finding.level,
        first_at: times().min().unwrap_or(Timestamp(0)),
        last_at: times().max().unwrap_or(Timestamp(0)),
        rules,
    }
}

/// The latest first, after the cursor.
fn page<T: Clone + serde::Serialize>(
    items: &[T],
    cursor: Option<u64>,
    limit: PageLimit,
    number: impl Fn(&T) -> u64,
) -> Result<Page<T>, ErrorCode> {
    let mut items = items.to_vec();
    items.sort_by_key(|item| std::cmp::Reverse(number(item)));
    items.retain(|item| cursor.is_none_or(|cursor| number(item) < cursor));
    Page::fill(items, limit, number).map_err(|_| ErrorCode::TooLarge)
}

fn now() -> Timestamp {
    let since = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
    Timestamp(since.as_millis() as i64)
}

/// Who owns what this process creates.
fn owner() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the pseudo handle needs no closing; `token` receives a new handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is new and owned here.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut buffer = [0_u64; 64];
    let (mut length, mut text) = (0, null_mut());
    // SAFETY: the buffer is as long as stated and aligned; it starts with the pointer to the SID,
    // which is inside it. `text` receives a terminated string, freed below.
    unsafe {
        let read = GetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            buffer.as_mut_ptr().cast::<c_void>(),
            size_of_val(&buffer) as u32,
            &mut length,
        );
        if read == 0 || ConvertSidToStringSidW(*buffer.as_ptr().cast::<PSID>(), &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = (0..).take_while(|&at| *text.add(at) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}
