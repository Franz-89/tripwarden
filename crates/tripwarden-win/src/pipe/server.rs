//! The side of the service.
//!
//! All the instances of the pipe are created at the start and reused until the end, so that the
//! name is never free and no instance is created later. Each has a thread that waits for a caller
//! and serves it; a request runs on a thread of its own.

use std::collections::VecDeque;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tripwarden_protocol::{
    Call, Caller, ClosingReason, ErrorCode, FrameError, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    News, Request, Response, ServerMessage, Who, authorize, read_frame, read_hello, write_frame,
    write_hello,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};

use super::io::{Arrived, Event, Listening, PARTING, Pipe, cancel_io, result, told_to_stop, wait};
use super::security::{Descriptor, client_account, client_role};
use super::wide_name;

/// How much news may wait for one subscriber.
const NEWS_WAITING: usize = 64;
/// What Windows is asked to hold for each direction of each instance.
const BUFFER: u32 = 4 * 1024;

/// Lets a handler know that whoever asked went away before the answer.
#[derive(Clone, Default)]
pub struct Leaving(Arc<Mutex<Departure>>);

#[derive(Default)]
struct Departure {
    gone: bool,
    then: Option<Box<dyn FnOnce() + Send>>,
}

impl Leaving {
    /// Runs `then` once if the caller leaves, at once if it already has. It runs on the thread
    /// of the connection, which it must not hold.
    pub fn when_left(&self, then: impl FnOnce() + Send + 'static) {
        let mut departure = lock(&self.0);
        if !departure.gone {
            departure.then = Some(Box::new(then));
            return;
        }
        drop(departure);
        then();
    }

    fn leave(&self) {
        let then = {
            let mut departure = lock(&self.0);
            departure.gone = true;
            departure.then.take()
        };
        if let Some(then) = then {
            then();
        }
    }
}

/// What answers the requests.
///
/// Calls run at the same time for different connections and may be slow. Only requests that the
/// caller is allowed to make arrive here.
pub trait Handler: Send + Sync + 'static {
    fn handle(&self, request: &Request, caller: Caller) -> Response;

    /// [`Handler::handle`], told also which user asks, when the system says. A handler whose
    /// answer depends on the user overrides this one.
    fn handle_for(&self, request: &Request, who: Who) -> Response {
        self.handle(request, who.caller)
    }

    /// [`Handler::handle_for`], told also when the caller goes away meanwhile. A handler whose
    /// answer may be long in coming overrides this one, to give up what is waited for.
    fn handle_leaving(&self, request: &Request, who: Who, leaving: &Leaving) -> Response {
        let _ = leaving;
        self.handle_for(request, who)
    }

    /// A connection asked for news and was not answered with an error.
    fn subscribed(&self, news: NewsSender) {
        drop(news);
    }
}

impl<F> Handler for F
where
    F: Fn(&Request, Caller) -> Response + Send + Sync + 'static,
{
    fn handle(&self, request: &Request, caller: Caller) -> Response {
        self(request, caller)
    }
}

/// How much a caller may take. The defaults are those of the service; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Connections at once, from 1 to 60.
    pub connections: usize,
    /// Connections at once of one user, counted apart for its elevated programs.
    pub per_user: usize,
    /// How many more than that the elevated programs of one user may have.
    pub more_for_administrators: usize,
    /// Connections that only administrators may take.
    pub reserved: usize,
    /// To send the greeting.
    pub hello: Duration,
    /// To finish a message once begun, and to accept one.
    pub message: Duration,
    /// Without a request, for a connection that has not subscribed.
    pub idle: Duration,
    /// Requests per second of one connection of a user who is not an administrator; the ones
    /// beyond it wait their turn.
    pub user_requests: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 16,
            per_user: 4,
            more_for_administrators: 0,
            reserved: 4,
            hello: Duration::from_secs(5),
            message: Duration::from_secs(10),
            idle: Duration::from_secs(60),
            user_requests: 20,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing is left half done under these locks.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many requests of one connection are let through: as many as fit in a second at once,
/// then at that rate.
struct Pace {
    free: f64,
    last: Instant,
}

impl Pace {
    fn new(per_second: u32, now: Instant) -> Self {
        Self {
            free: f64::from(per_second),
            last: now,
        }
    }

    /// Takes one request and says how long it has to wait.
    fn take(&mut self, per_second: u32, now: Instant) -> Duration {
        let rate = f64::from(per_second.max(1));
        let rested = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        // Below zero: the turns already promised.
        self.free = (self.free + rested * rate).min(rate) - 1.0;
        Duration::from_secs_f64((-self.free / rate).max(0.0))
    }
}

struct Outbox {
    /// `None` once the connection is over.
    waiting: Mutex<Option<VecDeque<News>>>,
    wake: Event,
    /// Set when too much was waiting: it also ends the connection.
    overflow: Event,
}

/// Sends news to one subscriber, from any thread and without ever waiting for it.
#[derive(Clone)]
pub struct NewsSender(Arc<Outbox>);

impl NewsSender {
    /// `false` when the connection is over, and the sender can be dropped. A subscriber that lets
    /// too much pile up is disconnected, and starts again.
    pub fn send(&self, news: News) -> bool {
        let mut waiting = lock(&self.0.waiting);
        match waiting.as_mut() {
            Some(queue) if queue.len() < NEWS_WAITING => {
                queue.push_back(news);
                self.0.wake.set();
                true
            }
            Some(_) => {
                *waiting = None;
                self.0.overflow.set();
                false
            }
            None => false,
        }
    }
}

struct Shared {
    handler: Arc<dyn Handler>,
    limits: Limits,
    stop: Event,
    /// The user and role of each connection being served.
    places: Mutex<Vec<(String, Caller)>>,
    /// A refused caller is being told why.
    refusing: AtomicBool,
}

/// A connection counted against the limits, until dropped.
struct Place<'a> {
    shared: &'a Shared,
    account: (String, Caller),
}

/// Whether one more connection of `account` stays within the limits, given those being served.
fn has_room(places: &[(String, Caller)], account: &(String, Caller), limits: &Limits) -> bool {
    let of_this = places.iter().filter(|&taken| taken == account).count();
    let of_users = places
        .iter()
        .filter(|taken| taken.1 == Caller::User)
        .count();
    let open_to_users = limits.connections.saturating_sub(limits.reserved);
    match account.1 {
        Caller::Administrator => of_this < limits.per_user + limits.more_for_administrators,
        Caller::User => of_this < limits.per_user && of_users < open_to_users,
    }
}

impl<'a> Place<'a> {
    fn take(shared: &'a Shared, account: (String, Caller)) -> Option<Self> {
        let mut places = lock(&shared.places);
        if !has_room(&places, &account, &shared.limits) {
            return None;
        }
        places.push(account.clone());
        Some(Self { shared, account })
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut places = lock(&self.shared.places);
        if let Some(index) = places.iter().position(|taken| *taken == self.account) {
            places.swap_remove(index);
        }
    }
}

/// The turn to tell a refused caller why, until dropped.
///
/// Refused callers cannot keep an administrator out. Only one at a time is greeted, briefly,
/// and only while another instance is left listening; all the others are cut as soon
/// as they are accepted. So however many connect and whatever they do, they hold one instance,
/// and of the reserved ones the rest stay free.
struct Refusal<'a>(&'a Shared);

impl<'a> Refusal<'a> {
    fn take(shared: &'a Shared) -> Option<Self> {
        // The instance of this caller and at least one more.
        let spare = lock(&shared.places).len() + 2 <= shared.limits.connections;
        (spare && !shared.refusing.swap(true, Ordering::SeqCst)).then(|| Self(shared))
    }
}

impl Drop for Refusal<'_> {
    fn drop(&mut self) {
        self.0.refusing.store(false, Ordering::SeqCst);
    }
}

/// The pipe of the service, serving until stopped or dropped.
pub struct Server {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Server {
    /// Fails with `AlreadyExists` when another program has the name: its pipe is never joined.
    pub fn start(name: &str, handler: impl Handler, limits: Limits) -> io::Result<Self> {
        if !(1..=60).contains(&limits.connections) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "from 1 to 60 connections",
            ));
        }
        let instances = create_instances(name, limits.connections)?;
        let mut server = Self {
            shared: Arc::new(Shared {
                handler: Arc::new(handler),
                limits,
                stop: Event::manual()?,
                places: Mutex::default(),
                refusing: AtomicBool::new(false),
            }),
            threads: Vec::new(),
        };
        for instance in instances {
            let shared = Arc::clone(&server.shared);
            // A failure drops `server`, which stops the threads already started.
            let thread = thread::Builder::new()
                .name("tripwarden-pipe".into())
                .spawn(move || listen(&shared, &Arc::new(instance)))?;
            server.threads.push(thread);
        }
        Ok(server)
    }

    /// Closes every connection, saying why to those that are reading, and ends the threads, in
    /// about a second at most. A request still in the handler is left to
    /// finish on its own, and its answer is lost.
    pub fn stop(&mut self) {
        self.shared.stop.set();
        for thread in self.threads.drain(..) {
            // A thread that panicked has ended too.
            let _ = thread.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn create_instances(name: &str, count: usize) -> io::Result<Vec<OwnedHandle>> {
    let name = wide_name(name)?;
    let descriptor = Descriptor::new()?;
    let attributes = descriptor.attributes();
    let mut instances = Vec::with_capacity(count);
    for index in 0..count {
        let first = if index == 0 {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
        // SAFETY: the name is NUL-terminated; the attributes and their descriptor outlive the call.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                count as u32,
                BUFFER,
                BUFFER,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            let taken = index == 0
                && matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY)
                );
            return Err(if taken {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("another program has the pipe name: {error}"),
                )
            } else {
                error
            });
        }
        // SAFETY: the handle is new and owned here.
        instances.push(unsafe { OwnedHandle::from_raw_handle(pipe) });
    }
    Ok(instances)
}

/// Serves one caller after another on one instance, until told to stop.
fn listen(shared: &Shared, instance: &Arc<OwnedHandle>) {
    let handle = instance.as_raw_handle();
    loop {
        match accept(handle, &shared.stop) {
            Ok(true) => {
                // A caller whose process cannot be examined shares the places of its kind.
                let account =
                    client_account(handle).unwrap_or_else(|_| (String::new(), Caller::User));
                // Why a connection ended is nothing the service needs: it is closed.
                if let Some(_place) = Place::take(shared, account) {
                    let _ = serve(shared, instance);
                } else if let Some(_turn) = Refusal::take(shared) {
                    let _ = refuse(shared, instance);
                }
            }
            Ok(false) => return,
            // Whatever is wrong, do not spin on it.
            Err(_) => {
                let pause = Instant::now() + Duration::from_millis(100);
                if !matches!(wait(&[shared.stop.raw()], Some(pause)), Ok(None)) {
                    return;
                }
            }
        }
        // SAFETY: the handle is open; with no caller the call only fails.
        unsafe { DisconnectNamedPipe(handle) };
    }
}

/// Waits for a caller; `false` when told to stop.
fn accept(pipe: HANDLE, stop: &Event) -> io::Result<bool> {
    let connected = Event::manual()?;
    let mut overlapped = OVERLAPPED {
        hEvent: connected.raw(),
        ..OVERLAPPED::default()
    };
    // SAFETY: the handle is open; `overlapped` lives until the operation has ended below.
    let done = unsafe { ConnectNamedPipe(pipe, &mut overlapped) };
    if done == 0 {
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_IO_PENDING) => {}
            // Also a caller that has already left: serving it ends at once.
            Some(ERROR_PIPE_CONNECTED | ERROR_NO_DATA) => return Ok(true),
            _ => return Err(error),
        }
    }
    match wait(&[stop.raw(), connected.raw()], None) {
        // SAFETY: the operation on this handle has ended.
        Ok(Some(1)) => unsafe { result(pipe, &overlapped) }.map(|_| true),
        other => {
            // SAFETY: the operation was started on this handle.
            unsafe { cancel_io(pipe, &overlapped) };
            other.map(|_| false)
        }
    }
}

/// The connection of one caller.
struct Connection<'a> {
    shared: &'a Shared,
    pipe: Pipe,
    outbox: Arc<Outbox>,
    subscribed: bool,
    /// Nothing more is sent: the reason was said, or a message was cut halfway.
    mute: bool,
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        *lock(&self.outbox.waiting) = None;
    }
}

fn serve(shared: &Shared, instance: &Arc<OwnedHandle>) -> Result<(), FrameError> {
    Connection::new(shared, instance)?.run()
}

/// Greets a caller for whom there is no place, and tells it so.
fn refuse(shared: &Shared, instance: &Arc<OwnedHandle>) -> Result<(), FrameError> {
    let deadline = Instant::now() + PARTING;
    let mut connection = Connection::new(shared, instance)?;
    connection.greet(deadline, PARTING)?;
    connection.part(ClosingReason::TooManyConnections, deadline);
    Ok(())
}

impl<'a> Connection<'a> {
    fn new(shared: &'a Shared, instance: &Arc<OwnedHandle>) -> Result<Self, FrameError> {
        Ok(Self {
            shared,
            pipe: Pipe::new(Arc::clone(instance))?,
            outbox: Arc::new(Outbox {
                waiting: Mutex::new(Some(VecDeque::new())),
                wake: Event::auto()?,
                overflow: Event::manual()?,
            }),
            subscribed: false,
            mute: false,
        })
    }

    /// Exchanges the greetings: the caller's by `hello_by`, then ours within `reply`.
    fn greet(&mut self, hello_by: Instant, reply: Duration) -> Result<(), FrameError> {
        let stop = [self.shared.stop.raw()];
        let hello = read_hello(&mut self.pipe.within(&stop, hello_by));
        if !matches!(hello, Ok(()) | Err(FrameError::Version { .. })) {
            return hello;
        }
        // Also to another version, so that it can say which two met.
        write_hello(&mut self.pipe.within(&stop, Instant::now() + reply))?;
        if hello.is_err() {
            // Cutting now would throw away the greeting just written: wait for it to be read.
            let parting = Instant::now() + PARTING;
            self.pipe.receive(&stop, None, Some(parting))?;
        }
        hello
    }

    fn run(&mut self) -> Result<(), FrameError> {
        let limits = self.shared.limits;
        self.greet(Instant::now() + limits.hello, limits.message)?;
        let served = self.converse();
        if let Some(reason) = self.ending() {
            self.part(reason, self.parting_by());
        }
        served
    }

    /// Why the service itself is closing this connection, if it is.
    fn ending(&self) -> Option<ClosingReason> {
        if self.shared.stop.is_set() {
            Some(ClosingReason::ServiceStopping)
        } else if lock(&self.outbox.waiting).is_none() {
            Some(ClosingReason::TooMuchNews)
        } else {
            None
        }
    }

    /// When a connection that is closing must be gone: one limit, begun by a message that had to
    /// be finished first.
    fn parting_by(&self) -> Instant {
        self.pipe
            .parting()
            .unwrap_or_else(|| Instant::now() + PARTING)
    }

    /// Says why the connection closes, as the last message, and waits for it to be read; ends by
    /// `deadline`.
    fn part(&mut self, reason: ClosingReason, deadline: Instant) {
        if std::mem::replace(&mut self.mute, true) {
            return;
        }
        let last = ServerMessage::News(News::Closing(reason));
        let mut within = self.pipe.within(&[], deadline);
        if write_frame(&mut within, &last, MAX_RESPONSE_BYTES).is_err() {
            return;
        }
        // Disconnecting now could throw the message away: the caller closes once it has it, and
        // what it sends meanwhile is not looked at.
        while Instant::now() < deadline {
            match self.pipe.receive(&[], None, Some(deadline)) {
                Ok(Arrived::Data) => self.pipe.discard(),
                _ => return,
            }
        }
    }

    fn converse(&mut self) -> Result<(), FrameError> {
        let limits = self.shared.limits;
        let outbox = Arc::clone(&self.outbox);
        let stop = [self.shared.stop.raw(), outbox.overflow.raw()];
        let mut who = client_role(self.pipe.raw())?;

        let mut idle_since = Instant::now();
        let mut pace = Pace::new(limits.user_requests, idle_since);
        loop {
            self.send_news()?;
            // Also with requests already read and waiting.
            if self.ending().is_some() {
                return Ok(());
            }
            let deadline = (!self.subscribed).then(|| idle_since + limits.idle);
            match self
                .pipe
                .receive(&stop, Some(outbox.wake.raw()), deadline)?
            {
                Arrived::Woken => continue,
                Arrived::Closed => return Ok(()),
                Arrived::Data => {}
            }
            let deadline = Instant::now() + limits.message;
            let Some(call) =
                read_frame::<Call>(&mut self.pipe.within(&stop, deadline), MAX_REQUEST_BYTES)?
            else {
                return Ok(());
            };
            if who.caller == Caller::User {
                let turn = pace.take(limits.user_requests, Instant::now());
                // Only the stop ends the wait before its time; it is seen below.
                if !turn.is_zero() {
                    wait(&[self.shared.stop.raw()], Some(Instant::now() + turn))?;
                }
            }
            // Read again, and not remembered from the start, for what needs an administrator.
            if call.request.needs_administrator() {
                who = client_role(self.pipe.raw())?;
            }
            let response = match authorize(&call.request, who.caller) {
                Ok(()) => self.ask(call.request, who.clone())?,
                Err(refused) => Response::Error(refused.into()),
            };
            self.reply(call.id, response)?;
            idle_since = Instant::now();
        }
    }

    fn send(&mut self, message: &ServerMessage) -> Result<(), FrameError> {
        // Neither cuts the message being written at once: the reason can follow it.
        let hurry = [self.shared.stop.raw(), self.outbox.overflow.raw()];
        let deadline = Instant::now() + self.shared.limits.message;
        let sent = write_frame(
            &mut self.pipe.finishing(&hurry, deadline),
            message,
            MAX_RESPONSE_BYTES,
        );
        // Of one too large nothing has left.
        if !matches!(sent, Ok(()) | Err(FrameError::TooLarge)) {
            self.mute = true;
        }
        sent
    }

    fn reply(&mut self, id: u64, response: Response) -> Result<(), FrameError> {
        match self.send(&ServerMessage::Reply { id, response }) {
            // Nothing of it has left.
            Err(FrameError::TooLarge) => self.send(&ServerMessage::Reply {
                id,
                response: Response::Error(ErrorCode::TooLarge),
            }),
            sent => sent,
        }
    }

    fn send_news(&mut self) -> Result<(), FrameError> {
        // News still waiting when the service stops is not sent.
        while !self.shared.stop.is_set() {
            let news = lock(&self.outbox.waiting)
                .as_mut()
                .and_then(VecDeque::pop_front);
            let Some(news) = news else {
                return Ok(());
            };
            self.send(&ServerMessage::News(news))?;
        }
        Ok(())
    }

    /// Runs the handler on a thread of its own, so that news still flows while it works and a
    /// stop does not wait for it. The connection keeps its place until the handler is done.
    fn ask(&mut self, request: Request, who: Who) -> Result<Response, FrameError> {
        let subscribes = request == Request::Subscribe && !self.subscribed;
        // Its answer can be long in coming, and holds a place that others may want.
        let may_be_given_up = matches!(request, Request::ScanFile { .. });
        let handler = Arc::clone(&self.shared.handler);
        let sender = subscribes.then(|| NewsSender(Arc::clone(&self.outbox)));
        let leaving = Leaving::default();
        let told = leaving.clone();
        let working = thread::Builder::new()
            .name("tripwarden-request".into())
            .spawn(move || {
                let response = handler.handle_leaving(&request, who, &told);
                if let Some(sender) = sender
                    && !matches!(response, Response::Error(_))
                {
                    handler.subscribed(sender);
                }
                response
            });
        let Ok(working) = working else {
            return Ok(Response::Error(ErrorCode::Busy));
        };
        let outbox = Arc::clone(&self.outbox);
        let mut sent = Ok(());
        loop {
            let mut handles = vec![self.shared.stop.raw(), working.as_raw_handle()];
            let mut read = None;
            if sent.is_ok() {
                // A read under way, not a thread or a timer, shows that the caller left.
                match self.pipe.listen() {
                    Ok(Listening::On(event)) => read = Some(event),
                    // One that floods while it waits does not keep the place unseen.
                    Ok(Listening::Full) if !may_be_given_up => {}
                    _ => sent = Err(left()),
                }
            }
            // Not once the caller is gone: news to send would hide that.
            if sent.is_ok() {
                handles.extend([outbox.overflow.raw(), outbox.wake.raw()]);
                handles.extend(read);
            }
            if sent.is_err() {
                // Let the caller know at once; the place stays taken while the handler runs.
                // SAFETY: the handle is open.
                unsafe { DisconnectNamedPipe(self.pipe.raw()) };
                leaving.leave();
            }
            match wait(&handles, None)? {
                Some(0) | None => return Err(told_to_stop().into()),
                Some(1) => break,
                Some(2) => {
                    self.part(ClosingReason::TooMuchNews, self.parting_by());
                    sent = Err(FrameError::Io(io::ErrorKind::WouldBlock.into()));
                }
                Some(3) => sent = self.send_news(),
                Some(_) => {
                    if !self.pipe.heard().unwrap_or(false) {
                        sent = Err(left());
                    }
                }
            }
        }
        // A panic in the handler ends its thread only.
        let response = working
            .join()
            .unwrap_or(Response::Error(ErrorCode::Internal));
        sent?;
        if subscribes && !matches!(response, Response::Error(_)) {
            self.subscribed = true;
        }
        Ok(response)
    }
}

fn left() -> FrameError {
    FrameError::Io(io::ErrorKind::BrokenPipe.into())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn what_is_to_be_done_when_a_caller_leaves_is_done_once() {
        for leaves_first in [false, true] {
            let (leaving, done) = (Leaving::default(), Arc::new(AtomicUsize::new(0)));
            let count = Arc::clone(&done);
            let then = move || {
                count.fetch_add(1, Ordering::SeqCst);
            };
            if leaves_first {
                leaving.leave();
                leaving.when_left(then);
            } else {
                leaving.when_left(then);
                assert_eq!(done.load(Ordering::SeqCst), 0);
                leaving.leave();
            }
            leaving.leave();
            assert_eq!(done.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn requests_beyond_the_rate_wait() {
        let start = Instant::now();
        let mut pace = Pace::new(10, start);
        for _ in 0..10 {
            assert_eq!(pace.take(10, start), Duration::ZERO);
        }
        let wait = pace.take(10, start);
        assert!(wait > Duration::from_millis(99) && wait < Duration::from_millis(101));
        // One after the other, each at its turn.
        let wait = pace.take(10, start + wait);
        assert!(wait > Duration::from_millis(99) && wait < Duration::from_millis(101));
        // A rest gives back one second of them, not more.
        let later = start + Duration::from_secs(60);
        for _ in 0..10 {
            assert_eq!(pace.take(10, later), Duration::ZERO);
        }
        assert!(pace.take(10, later) > Duration::ZERO);
    }

    // Through the pipe, a run with administrator rights cannot show what a user is refused.
    #[test]
    fn users_cannot_take_the_places_of_administrators() {
        let limits = Limits::default();
        let user = |name: &str| (name.to_string(), Caller::User);
        let administrator = |name: &str| (name.to_string(), Caller::Administrator);
        let mut places = vec![user("a"); 4];
        assert!(
            !has_room(&places, &user("a"), &limits),
            "a fifth of one user"
        );
        // The elevated programs of that user are counted apart.
        assert!(has_room(&places, &administrator("a"), &limits));
        places.extend(vec![user("b"); 4]);
        places.extend(vec![user("c"); 4]);
        assert!(
            !has_room(&places, &user("d"), &limits),
            "a thirteenth of users"
        );
        for _ in 0..limits.reserved {
            assert!(has_room(&places, &administrator("d"), &limits));
            places.push(administrator("d"));
        }
        assert!(!has_room(&places, &administrator("d"), &limits));
    }

    #[test]
    fn the_elevated_programs_of_a_user_may_have_more_connections() {
        let limits = Limits {
            more_for_administrators: 2,
            ..Limits::default()
        };
        let account = |caller| ("a".to_string(), caller);
        let places = |caller| vec![account(caller); 4];
        let (user, administrator) = (Caller::User, Caller::Administrator);
        assert!(!has_room(&places(user), &account(user), &limits));
        assert!(has_room(
            &places(administrator),
            &account(administrator),
            &limits
        ));
    }

    #[test]
    fn refused_callers_are_told_why_one_at_a_time_and_only_with_an_instance_to_spare() {
        let limits = Limits {
            connections: 4,
            ..Limits::default()
        };
        let shared = Shared {
            handler: Arc::new(|_: &Request, _: Caller| Response::Done),
            limits,
            stop: Event::manual().unwrap(),
            places: Mutex::default(),
            refusing: AtomicBool::new(false),
        };
        let turn = Refusal::take(&shared);
        assert!(turn.is_some());
        assert!(Refusal::take(&shared).is_none(), "a second one");
        drop(turn);
        assert!(Refusal::take(&shared).is_some());
        // With three served, this caller has the last instance.
        lock(&shared.places).extend(vec![(String::new(), Caller::User); 3]);
        assert!(Refusal::take(&shared).is_none(), "no instance to spare");
    }
}
