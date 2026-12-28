//! What answers the pipe: every request is passed to the core thread and waited for, with a
//! limit. Who asks comes only from the token, as the pipe gives it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use tripwarden_protocol::{Caller, ErrorCode, News, Request, Response, Who};
use tripwarden_service::{QUEUE_PATIENCE, READING_PATIENCE};
use tripwarden_win::pipe::{Handler, Leaving, NewsSender};

use super::actions::extra_time;
use super::engine::Limits;
use super::paths;
use super::queue::{Asked, Message, Queue, Subscriber};

/// Longest wait for room in the queue.
const ROOM: Duration = Duration::from_secs(5);
/// Longest wait for the core to take a request, and then for its answer, to which what an action
/// may take is added.
pub(crate) const ANSWER: Duration = Duration::from_secs(90);
/// A minute longer than the core holds a request for a file, in its queue and while it is read.
const SCAN: Duration =
    Duration::from_millis((QUEUE_PATIENCE + READING_PATIENCE).unsigned_abs() + 60_000);

/// How long the jobs of a request may take, at the limits of the service; `None` for a request
/// that is answered at once. Only one request that changes the PC is carried out at a time, the
/// others are refused at once; requests for files that wait are few, and the pipe has room for
/// their connections.
fn time_to_act(request: &Request) -> Option<Duration> {
    let job = Limits::default().action;
    let count = |items: &[u32]| u32::try_from(items.len()).unwrap_or(u32::MAX);
    let large = job + extra_time(u64::MAX);
    let jobs = match request {
        // Each action is prepared and run, and each of the two may be on a large file.
        Request::RunActions { actions, .. } => {
            large.saturating_mul(count(actions).saturating_mul(2))
        }
        Request::Undo { steps, .. } => large.saturating_mul(count(steps)),
        Request::RestoreQuarantined { .. } => large,
        Request::DeleteQuarantined { .. } => job,
        Request::ScanFile { .. } => return Some(SCAN),
        _ => return None,
    };
    // Sizes may be being read first.
    Some(jobs.saturating_add(job))
}

/// The longest the service takes to answer a request that changes the PC or has a file read:
/// who asks must wait this long. `None` for the others.
pub(crate) fn longest_answer(request: &Request) -> Option<Duration> {
    let acting = time_to_act(request)?;
    Some(acting.saturating_add(ROOM + ANSWER * 2))
}

impl Subscriber for NewsSender {
    fn send(&self, news: News) -> bool {
        NewsSender::send(self, news)
    }
}

pub(crate) struct Requests {
    pub queue: Arc<Queue>,
    pub wait: Duration,
}

impl Handler for Requests {
    fn handle(&self, request: &Request, caller: Caller) -> Response {
        self.handle_for(request, caller.into())
    }

    fn handle_for(&self, request: &Request, who: Who) -> Response {
        self.handle_leaving(request, who, &Leaving::default())
    }

    fn handle_leaving(&self, request: &Request, who: Who, leaving: &Leaving) -> Response {
        const BUSY: Response = Response::Error(ErrorCode::Busy);
        let mut request = request.clone();
        // The path asked for and the one read, when a file is asked for.
        let mut paths = None;
        // Here and not on the core thread, which must not wait for a disk.
        if let Request::ScanFile { path } = &mut request {
            match paths::resolve(path) {
                Ok(real) => {
                    paths = Some((path.clone(), real.clone()));
                    *path = real;
                }
                Err(refused) => return Response::Error(refused),
            }
        }
        let (reply, answer) = mpsc::sync_channel(1);
        let claimed = Arc::new(AtomicBool::new(false));
        let asked = Asked {
            request: request.clone(),
            caller: who.caller,
            user: who.user,
            reply,
            claimed: Arc::clone(&claimed),
        };
        if !self.queue.push(Message::Request(asked), ROOM) {
            return BUSY;
        }
        // Only a file asked for is given up: what was asked to be done is done all the same.
        if matches!(request, Request::ScanFile { .. }) {
            let (queue, claimed) = (Arc::clone(&self.queue), Arc::clone(&claimed));
            leaving.when_left(move || {
                // Claimed here first, the core never takes it; else it is told to forget it.
                if claimed.swap(true, Ordering::SeqCst) {
                    queue.push_result(Message::Left(claimed));
                }
            });
        }
        let response = match answer.recv_timeout(self.wait) {
            Ok(response) => response,
            Err(RecvTimeoutError::Disconnected) => BUSY,
            // Not taken yet: it never will be, so "busy" is true.
            Err(RecvTimeoutError::Timeout) if !claimed.swap(true, Ordering::SeqCst) => BUSY,
            // Under way: its outcome is not known, and it is not called a success.
            Err(RecvTimeoutError::Timeout) => {
                let acting = time_to_act(&request).unwrap_or_default();
                answer
                    .recv_timeout(self.wait.saturating_add(acting))
                    .unwrap_or(Response::Error(ErrorCode::Internal))
            }
        };
        match &paths {
            Some((asked, read)) => response.read_from(asked, read),
            None => response,
        }
    }

    fn subscribed(&self, news: NewsSender) {
        // With no room the sender is dropped, and the subscriber gets no news.
        self.queue.push(Message::Subscribe(Box::new(news)), ROOM);
    }
}
