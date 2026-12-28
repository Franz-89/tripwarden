//! The side of the programs that talk to the service.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tripwarden_protocol::{
    Call, ClosingReason, FrameError, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, News, Request,
    Response, ServerMessage, read_frame, read_hello, write_frame, write_hello,
};
use windows_sys::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

use super::io::{Arrived, Pipe};
use super::security::{ADMINISTRATORS, SYSTEM, owner};
use super::{CLIENT_ACCESS, wide_name};

/// Time to wait for a free place.
const BUSY: Duration = Duration::from_secs(3);
/// Time for the greetings, and to finish a message once begun.
const MESSAGE: Duration = Duration::from_secs(10);
/// News kept while a call waits for its answer.
const NEWS_KEPT: usize = 1024;

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Frame(FrameError),
    /// The pipe belongs to someone who cannot be the service; nothing was sent to it.
    NotTheService,
    /// No place became free, or the answer did not come in time.
    TimedOut,
    /// The service closed the connection: connect again.
    Closed,
    /// The service said why it was closing the connection: connect again.
    Closing(ClosingReason),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cannot talk to the service: {error}"),
            Self::Frame(error) => error.fmt(f),
            Self::NotTheService => f.write_str("the pipe does not belong to the service"),
            Self::TimedOut => f.write_str("the service did not answer in time"),
            Self::Closed => f.write_str("the service closed the connection"),
            Self::Closing(reason) => {
                let why = match reason {
                    ClosingReason::TooManyConnections => "there are too many connections",
                    ClosingReason::TooMuchNews => "too much news was waiting to be read",
                    ClosingReason::ServiceStopping => "it is stopping",
                };
                write!(f, "the service closed the connection because {why}")
            }
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        let closed = matches!(
            error.raw_os_error().map(|code| code as u32),
            Some(ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
        ) || error.kind() == io::ErrorKind::BrokenPipe;
        match error.kind() {
            _ if closed => Self::Closed,
            io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Io(error),
        }
    }
}

impl From<FrameError> for ClientError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Io(error) => error.into(),
            FrameError::Closed | FrameError::Truncated => Self::Closed,
            other => Self::Frame(other),
        }
    }
}

/// A connection to the service.
pub struct Client {
    /// `None` after a failure that leaves the start of the next message unknown.
    pipe: Option<Pipe>,
    next_id: u64,
    news: VecDeque<News>,
}

impl Client {
    /// Connects to the service, after checking that the pipe belongs to the system or to the
    /// administrators: no one else can create a pipe in their name.
    pub fn connect(name: &str) -> Result<Self, ClientError> {
        Self::connect_to(name, &[SYSTEM, ADMINISTRATORS])
    }

    /// As [`Client::connect`], for a server run by hand or in tests, expecting the SID `owner`.
    pub fn connect_expecting(name: &str, expected: &str) -> Result<Self, ClientError> {
        Self::connect_to(name, &[expected])
    }

    fn connect_to(name: &str, owners: &[&str]) -> Result<Self, ClientError> {
        let mut pipe = Pipe::new(Arc::new(open(&wide_name(name)?)?))?;
        if !owners.contains(&owner(pipe.raw())?.as_str()) {
            return Err(ClientError::NotTheService);
        }
        let deadline = Instant::now() + MESSAGE;
        write_hello(&mut pipe.within(&[], deadline))?;
        read_hello(&mut pipe.within(&[], deadline))?;
        Ok(Self {
            pipe: Some(pipe),
            next_id: 0,
            news: VecDeque::new(),
        })
    }

    /// Makes a request and waits at most `limit` for its answer to begin; one that has begun
    /// gets 10 s to end. After [`ClientError::TimedOut`] the connection is still usable, unless
    /// a message was cut halfway.
    pub fn call(&mut self, request: Request, limit: Duration) -> Result<Response, ClientError> {
        let deadline = Instant::now() + limit;
        self.next_id += 1;
        let call = Call {
            id: self.next_id,
            request,
        };
        let pipe = self.pipe.as_mut().ok_or(ClientError::Closed)?;
        let sent = write_frame(&mut pipe.within(&[], deadline), &call, MAX_REQUEST_BYTES);
        if let Err(error) = sent {
            // A request over the limit has not left.
            if matches!(error, FrameError::TooLarge) {
                return Err(error.into());
            }
            // The service may have said why before it closed.
            let why = self.closing_reason();
            self.pipe = None;
            return Err(why.map_or_else(|| error.into(), ClientError::Closing));
        }
        loop {
            match self.receive(deadline)?.ok_or(ClientError::TimedOut)? {
                ServerMessage::Reply { id, response } if id == call.id => return Ok(response),
                // The late answer to a call that gave up.
                ServerMessage::Reply { .. } => {}
                ServerMessage::News(news) => {
                    if self.news.len() == NEWS_KEPT {
                        self.pipe = None;
                        return Err(ClientError::Closed);
                    }
                    self.news.push_back(news);
                }
            }
        }
    }

    /// The next news, waiting at most `limit` for it; `None` when there is none.
    pub fn news(&mut self, limit: Duration) -> Result<Option<News>, ClientError> {
        if let Some(news) = self.news.pop_front() {
            return Ok(Some(news));
        }
        let deadline = Instant::now() + limit;
        loop {
            match self.receive(deadline)? {
                None => return Ok(None),
                Some(ServerMessage::News(news)) => return Ok(Some(news)),
                Some(ServerMessage::Reply { .. }) => {}
            }
        }
    }

    /// The reason among what has already arrived, keeping the news before it.
    fn closing_reason(&mut self) -> Option<ClosingReason> {
        while self.news.len() < NEWS_KEPT {
            match self.receive(Instant::now()) {
                Ok(Some(ServerMessage::News(news))) => self.news.push_back(news),
                Ok(Some(ServerMessage::Reply { .. })) => {}
                Err(ClientError::Closing(reason)) => return Some(reason),
                Ok(None) | Err(_) => return None,
            }
        }
        None
    }

    /// `None` when nothing began to arrive by `deadline`. [`News::Closing`] is given as the
    /// error that it announces.
    fn receive(&mut self, deadline: Instant) -> Result<Option<ServerMessage>, ClientError> {
        let pipe = self.pipe.as_mut().ok_or(ClientError::Closed)?;
        let message = match pipe.receive(&[], None, Some(deadline)) {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return Ok(None),
            Err(error) => Err(error.into()),
            Ok(Arrived::Closed | Arrived::Woken) => Err(ClientError::Closed),
            Ok(Arrived::Data) => {
                let finish = deadline.max(Instant::now() + MESSAGE);
                read_frame(&mut pipe.within(&[], finish), MAX_RESPONSE_BYTES)
                    .map_err(ClientError::from)
                    .and_then(|message| match message {
                        Some(ServerMessage::News(News::Closing(reason))) => {
                            Err(ClientError::Closing(reason))
                        }
                        Some(message) => Ok(message),
                        None => Err(ClientError::Closed),
                    })
            }
        };
        if message.is_err() {
            self.pipe = None;
        }
        message.map(Some)
    }
}

/// Opens the pipe, giving the other side no more than the right to see who is calling: a false
/// server cannot act in the caller's name.
fn open(name: &[u16]) -> Result<OwnedHandle, ClientError> {
    let deadline = Instant::now() + BUSY;
    loop {
        // SAFETY: the name is NUL-terminated; the handle is not inherited.
        let pipe = unsafe {
            CreateFileW(
                name.as_ptr(),
                CLIENT_ACCESS,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        };
        if pipe != INVALID_HANDLE_VALUE {
            // SAFETY: the handle is new and owned here.
            return Ok(unsafe { OwnedHandle::from_raw_handle(pipe) });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(error.into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let millis = u32::try_from(left.as_millis()).unwrap_or(u32::MAX - 1);
        // Zero would mean the server's default time.
        if millis == 0 {
            return Err(ClientError::TimedOut);
        }
        // SAFETY: the name is NUL-terminated.
        if unsafe { WaitNamedPipeW(name.as_ptr(), millis) } == 0 {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(ERROR_SEM_TIMEOUT as i32) {
                ClientError::TimedOut
            } else {
                error.into()
            });
        }
    }
}
