//! What answers the pipe: every request is passed to the core thread and waited for, with a
//! limit. Who asks comes only from the token, as the pipe gives it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use tripwarden_protocol::{Caller, ErrorCode, News, Request, Response, Who};
use tripwarden_win::pipe::{Handler, NewsSender};

use super::queue::{Asked, Message, Queue, Subscriber};

/// Longest wait for room in the queue.
const ROOM: Duration = Duration::from_secs(5);
/// Longest wait for the core to take a request, and then for its answer. One action may take a
/// minute.
pub(crate) const ANSWER: Duration = Duration::from_secs(90);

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
        const BUSY: Response = Response::Error(ErrorCode::Busy);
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
        match answer.recv_timeout(self.wait) {
            Ok(response) => response,
            Err(RecvTimeoutError::Disconnected) => BUSY,
            // Not taken yet: it never will be, so "busy" is true.
            Err(RecvTimeoutError::Timeout) if !claimed.swap(true, Ordering::SeqCst) => BUSY,
            // Under way: its outcome is not known, and it is not called a success.
            Err(RecvTimeoutError::Timeout) => answer
                .recv_timeout(self.wait)
                .unwrap_or(Response::Error(ErrorCode::Internal)),
        }
    }

    fn subscribed(&self, news: NewsSender) {
        // With no room the sender is dropped, and the subscriber gets no news.
        self.queue.push(Message::Subscribe(Box::new(news)), ROOM);
    }
}
