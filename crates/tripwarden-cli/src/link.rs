//! What the commands need of the world around them.

use std::time::{Duration, Instant};

use tripwarden_protocol::{News, Request, Response};

/// A connection to the service.
pub trait Link {
    fn ask(&mut self, request: Request) -> Result<Response, LinkError>;
    /// The next news sent to a subscriber, waiting at most `limit`.
    fn news(&mut self, limit: Duration) -> Result<Option<News>, LinkError>;
}

impl<L: Link + ?Sized> Link for &mut L {
    fn ask(&mut self, request: Request) -> Result<Response, LinkError> {
        (**self).ask(request)
    }

    fn news(&mut self, limit: Duration) -> Result<Option<News>, LinkError> {
        (**self).news(limit)
    }
}

/// Why there is no connection, or no answer on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    NotRunning,
    /// The pipe did not let this program in.
    Denied,
    VersionMismatch {
        ours: u32,
        theirs: u32,
    },
    /// The connection ended, or the answer did not come; with what is known about why.
    Lost(String),
    /// The pipe is not the one of the service: someone else holds its name.
    NotTheService,
}

/// The time, for the waits of `check` and `watch`.
pub trait Clock {
    fn now(&self) -> Instant;
    fn sleep(&self, time: Duration);
}

/// The clock of the computer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }
}
