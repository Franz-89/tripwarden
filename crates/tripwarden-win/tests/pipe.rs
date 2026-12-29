//! The named pipe between the service and its programs. Every test has its own name.

#![cfg(windows)]

mod pipe_support;

use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pipe_support::*;
use tripwarden_protocol::{
    Call, Caller, ClosingReason, ErrorCode, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, News, PageLimit,
    Request, Response, ServerMessage, UndoResult, read_frame, read_hello, write_frame, write_hello,
};
use tripwarden_win::pipe::{Client, ClientError, Handler, Heard, Limits, NewsSender, Server, Wake};

#[test]
fn a_request_gets_its_answer() {
    let name = unique("answer");
    let (handler, seen) = Recorder::new();
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    let mut client = client(&name);
    for _ in 0..3 {
        assert_eq!(client.call(Request::Status, WAIT).unwrap(), Response::Done);
    }
    assert_eq!(
        client.call(Request::StartCheck, WAIT).unwrap(),
        Response::Done
    );
    assert_eq!(seen.try_iter().count(), 4);
}

#[test]
fn a_name_already_taken_is_an_error() {
    let name = unique("taken");
    let _first = Server::start(&name, done, Limits::default()).unwrap();
    let error = Server::start(&name, done, Limits::default()).err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);

    let other = unique("squatted");
    let _squatter = FakeServer::new(&other);
    let error = Server::start(&other, done, Limits::default())
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
}

#[test]
fn a_user_cannot_make_an_administrator_request() {
    let name = unique("refused");
    let (handler, seen) = Recorder::new();
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    // Whatever these tests run as, this token has no enabled Administrators group.
    as_token(&Token::without(&[ADMINISTRATORS]), || {
        let mut client = client(&name);
        for request in [Request::StopProtection, Request::RemoveIgnored { item: 1 }] {
            assert_eq!(
                client.call(request, WAIT).unwrap(),
                Response::Error(ErrorCode::NotAuthorized)
            );
        }
        assert_eq!(client.call(Request::Status, WAIT).unwrap(), Response::Done);
    });
    let seen: Vec<_> = seen.try_iter().collect();
    assert_eq!(seen, [(Request::Status, Caller::User)]);
}

#[test]
fn an_administrator_is_an_elevated_client_only() {
    let name = unique("elevation");
    let (handler, seen) = Recorder::new();
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    let answer = client(&name).call(Request::StopProtection, WAIT).unwrap();
    if administrator() {
        assert_eq!(answer, Response::Done);
        assert_eq!(seen.try_recv().unwrap().1, Caller::Administrator);
    } else {
        assert_eq!(answer, Response::Error(ErrorCode::NotAuthorized));
        assert!(seen.try_recv().is_err());
    }
}

#[test]
fn a_low_integrity_client_cannot_connect() {
    let name = unique("low");
    let _server = Server::start(&name, done, Limits::default()).unwrap();
    as_token(&Token::low_integrity(), || {
        let error = try_client(&name).err().unwrap();
        assert!(denied(&error), "{error:?}");
        // Not for reading only either, which would still take a place.
        for access in [GENERIC_READ, READ_CONTROL, FILE_READ_ATTRIBUTES] {
            let error = open(&name, access).err().unwrap();
            assert_eq!(error.raw_os_error(), Some(5), "{access:#x}");
        }
    });
    client(&name).call(Request::Status, WAIT).unwrap();
}

#[test]
fn the_security_descriptor_is_the_one_asked_for() {
    let name = unique("descriptor");
    let _server = Server::start(&name, done, Limits::default()).unwrap();
    let pipe = open(&name, CLIENT_ACCESS).unwrap();
    let text = descriptor(&pipe);
    for part in [
        "D:P",
        "(D;;FA;;;NU)",
        "(D;;FA;;;AN)",
        "(A;;FA;;;SY)",
        "(A;;FA;;;BA)",
        "(A;;0x12019b;;;IU)",
        "(ML;;NWNRNX;;;ME)",
    ] {
        assert!(text.contains(part), "{part} missing from {text}");
    }
    // Besides those, only the account that runs this server, which is not the system here.
    assert_eq!(text.matches("(A;").count(), 4, "{text}");
}

#[test]
fn an_interactive_user_cannot_add_an_instance() {
    if !interactive() {
        eprintln!("not an interactive logon: nothing to check");
        return;
    }
    let name = unique("instance");
    let _server = Server::start(&name, done, Limits::default()).unwrap();
    let user = user_sid();
    as_token(&Token::without(&[ADMINISTRATORS, &user]), || {
        let error = another_instance(&name).err().unwrap();
        assert_eq!(error.raw_os_error(), Some(5));
        // The same token may still read and write.
        client(&name).call(Request::Status, WAIT).unwrap();
    });
}

#[test]
fn a_silent_client_is_closed_and_holds_no_one() {
    let name = unique("silent");
    let limits = Limits {
        hello: Duration::from_secs(3),
        ..Limits::default()
    };
    let _server = Server::start(&name, done, limits).unwrap();
    let begun = Instant::now();
    let mut silent = open(&name, CLIENT_ACCESS).unwrap();
    client(&name).call(Request::Status, WAIT).unwrap();
    assert!(begun.elapsed() < Duration::from_millis(2900));
    assert!(ended(&mut silent));
    assert!(begun.elapsed() >= Duration::from_millis(2900));
    assert!(begun.elapsed() < WAIT);
}

#[test]
fn half_a_message_is_not_waited_for() {
    let name = unique("half");
    let limits = Limits {
        message: Duration::from_millis(400),
        ..Limits::default()
    };
    let _server = Server::start(&name, done, limits).unwrap();
    for sent in [&[20, 0][..], &[20, 0, 0, 0, b'{'][..]] {
        let mut pipe = greeted(&name);
        let begun = Instant::now();
        pipe.write_all(sent).unwrap();
        assert!(ended(&mut pipe));
        let waited = begun.elapsed();
        assert!(
            waited >= Duration::from_millis(350) && waited < WAIT,
            "{waited:?}"
        );
    }
}

#[test]
fn false_lengths_close_the_connection_at_once() {
    let name = unique("lengths");
    let (handler, seen) = Recorder::new();
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    let too_long = u32::try_from(MAX_REQUEST_BYTES + 1).unwrap();
    let begun = Instant::now();
    for length in [0, too_long, u32::MAX] {
        let mut pipe = retry(|| try_greeted(&name));
        pipe.write_all(&length.to_le_bytes()).unwrap();
        assert!(ended(&mut pipe), "{length}");
        // Before the greeting too.
        let mut pipe = open(&name, CLIENT_ACCESS).unwrap();
        pipe.write_all(&length.to_le_bytes()).unwrap();
        assert!(ended(&mut pipe), "{length}");
    }
    // Well before any of the time limits.
    assert!(begun.elapsed() < Duration::from_secs(4));
    assert!(seen.try_recv().is_err());
}

#[test]
fn a_disconnection_in_the_middle_frees_the_place() {
    let name = unique("gone");
    let limits = Limits {
        per_user: 1,
        ..Limits::default()
    };
    let _server = Server::start(&name, done, limits).unwrap();
    for sent in [&[][..], &[9][..], &[20, 0, 0, 0, b'{'][..]] {
        // Greeted also when refused: a request answered shows that the place is its own.
        let mut pipe = retry(|| try_answered(&name));
        pipe.write_all(sent).unwrap();
        drop(pipe);
        retry(|| served(&name));
    }
}

#[test]
fn a_client_that_never_reads_is_closed() {
    let name = unique("deaf");
    let limits = Limits {
        per_user: 1,
        message: Duration::from_millis(1000),
        ..Limits::default()
    };
    let big = |_: &Request, _: Caller| {
        Response::Undone(vec![
            UndoResult {
                step: 1,
                failed: None
            };
            50_000
        ])
    };
    let _server = Server::start(&name, big, limits).unwrap();
    let mut pipe = greeted(&name);
    write_frame(&mut pipe, &status_call(), MAX_REQUEST_BYTES).unwrap();
    assert!(served(&name).is_err(), "the only place is taken");
    let answer = retry(|| served(&name));
    assert!(matches!(answer, Response::Undone(steps) if steps.len() == 50_000));
}

#[test]
fn one_user_has_a_limited_number_of_places() {
    let name = unique("per-user");
    let _server = Server::start(&name, done, Limits::default()).unwrap();
    let held: Vec<Client> = (0..4).map(|_| client(&name)).collect();
    refused(&name);
    drop(held);
    retry(|| served(&name));
}

#[test]
fn places_are_kept_for_administrators() {
    let name = unique("reserved");
    let limits = Limits {
        connections: 3,
        per_user: 3,
        reserved: 1,
        ..Limits::default()
    };
    let _server = Server::start(&name, done, limits).unwrap();
    let _held = [client(&name), client(&name)];
    // The third place is for an administrator.
    // With no other instance left to listen, a refused caller is told nothing.
    assert_eq!(served(&name).is_ok(), administrator());
}

#[test]
fn when_every_place_is_taken_a_client_waits_and_gives_up() {
    let name = unique("full");
    let limits = Limits {
        connections: 2,
        reserved: 0,
        ..Limits::default()
    };
    let _server = Server::start(&name, done, limits).unwrap();
    let mut held = vec![client(&name), client(&name)];
    let begun = Instant::now();
    assert!(matches!(try_client(&name), Err(ClientError::TimedOut)));
    let waited = begun.elapsed();
    assert!(
        waited >= Duration::from_millis(2500) && waited < 2 * WAIT,
        "{waited:?}"
    );

    let waiting = thread::spawn({
        let name = name.clone();
        move || try_client(&name).map(drop)
    });
    thread::sleep(Duration::from_millis(300));
    held.pop();
    waiting.join().unwrap().unwrap();
}

#[test]
fn an_idle_connection_is_closed_unless_it_subscribed() {
    let name = unique("idle");
    let limits = Limits {
        idle: Duration::from_millis(600),
        ..Limits::default()
    };
    let (handler, _seen) = Recorder::new();
    let senders = Arc::clone(&handler.senders);
    let _server = Server::start(&name, handler, limits).unwrap();
    let mut idle = client(&name);
    let mut subscribed = client(&name);
    subscribed.call(Request::Subscribe, WAIT).unwrap();
    thread::sleep(Duration::from_millis(1500));
    assert!(matches!(
        idle.call(Request::Status, WAIT),
        Err(ClientError::Closed)
    ));
    assert!(senders.lock().unwrap()[0].send(progress(1)));
    assert_eq!(subscribed.news(WAIT).unwrap(), Some(progress(1)));
}

struct Slow {
    begun: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
    senders: Arc<Mutex<Vec<NewsSender>>>,
}

impl Handler for Slow {
    fn handle(&self, request: &Request, _: Caller) -> Response {
        if *request == Request::StartCheck {
            let _ = self.begun.send(());
            let _ = self.release.lock().unwrap().recv_timeout(2 * WAIT);
        }
        Response::Done
    }

    fn subscribed(&self, news: NewsSender) {
        self.senders.lock().unwrap().push(news);
    }
}

#[test]
fn a_slow_request_holds_no_one_else_and_no_news() {
    let name = unique("slow");
    let (begun, has_begun) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let senders: Arc<Mutex<Vec<NewsSender>>> = Arc::default();
    let handler = Slow {
        begun,
        release: Mutex::new(released),
        senders: Arc::clone(&senders),
    };
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    let mut slow = client(&name);
    slow.call(Request::Subscribe, WAIT).unwrap();
    let asking = thread::spawn(move || {
        // The answer comes late, after news sent while it was being prepared.
        let answer = slow.call(Request::StartCheck, 2 * WAIT).unwrap();
        (answer, slow.news(Duration::ZERO).unwrap())
    });
    has_begun.recv_timeout(WAIT).unwrap();
    let begun = Instant::now();
    client(&name).call(Request::Status, WAIT).unwrap();
    assert!(begun.elapsed() < WAIT / 2);
    senders.lock().unwrap()[0].send(progress(7));
    thread::sleep(Duration::from_millis(500));
    release.send(()).unwrap();
    let (answer, news) = asking.join().unwrap();
    assert_eq!(answer, Response::Done);
    assert_eq!(news, Some(progress(7)));
}

#[test]
fn news_arrives_in_order_and_too_much_of_it_closes() {
    let name = unique("news");
    let (handler, _seen) = Recorder::new();
    let senders = Arc::clone(&handler.senders);
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    let mut client = client(&name);
    assert_eq!(
        client.call(Request::Subscribe, WAIT).unwrap(),
        Response::Done
    );
    // A second time does not double the news.
    assert_eq!(
        client.call(Request::Subscribe, WAIT).unwrap(),
        Response::Done
    );
    assert_eq!(senders.lock().unwrap().len(), 1);
    let sender = senders.lock().unwrap()[0].clone();
    for done in 0..50 {
        assert!(sender.send(progress(done)));
    }
    for done in 0..50 {
        assert_eq!(client.news(WAIT).unwrap(), Some(progress(done)));
    }
    assert_eq!(client.news(Duration::from_millis(50)).unwrap(), None);
    // Still usable after a wait that found nothing.
    client.call(Request::Status, WAIT).unwrap();

    // Now the client stops reading. Sending never blocks, and at last gives up.
    let begun = Instant::now();
    let sent = (0..1_000_000)
        .take_while(|&i| sender.send(progress(i)))
        .count();
    assert!((64..1_000_000).contains(&sent), "{sent}");
    assert!(begun.elapsed() < WAIT);
    assert!(!sender.send(progress(0)));
    let error = loop {
        match client.news(WAIT) {
            Ok(Some(_)) => {}
            Ok(None) => panic!("the connection stayed open"),
            Err(error) => break error,
        }
    };
    assert!(closing(&error, ClosingReason::TooMuchNews), "{error:?}");
    assert!(matches!(client.news(WAIT), Err(ClientError::Closed)));
    // It starts over.
    retry(|| served(&name));
}

#[test]
fn a_call_that_takes_too_long_gives_up_and_the_late_answer_is_dropped() {
    let name = unique("late");
    let slow = |request: &Request, _: Caller| {
        if *request == Request::StartCheck {
            thread::sleep(Duration::from_millis(700));
            return Response::Error(ErrorCode::Busy);
        }
        Response::Done
    };
    let _server = Server::start(&name, slow, Limits::default()).unwrap();
    let mut client = client(&name);
    assert!(matches!(
        client.call(Request::StartCheck, Duration::from_millis(100)),
        Err(ClientError::TimedOut)
    ));
    assert_eq!(client.call(Request::Status, WAIT).unwrap(), Response::Done);
}

#[test]
fn one_wait_ends_with_an_answer_with_news_with_a_wake_or_with_its_time() {
    let name = unique("hear");
    let (begun, has_begun) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let senders: Arc<Mutex<Vec<NewsSender>>> = Arc::default();
    let handler = Slow {
        begun,
        release: Mutex::new(released),
        senders: Arc::clone(&senders),
    };
    let mut server = Server::start(&name, handler, Limits::default()).unwrap();
    let mut client = client(&name);
    let wake = Wake::new().unwrap();
    let by = || Some(Instant::now() + WAIT);

    let done = |id| Heard::Reply {
        id,
        response: Response::Done,
    };
    let first = client.send(Request::Subscribe, WAIT).unwrap();
    assert_eq!(client.hear(&wake, by()).unwrap(), done(first));

    // News, a wake and more news while an answer is being prepared.
    let slow = client.send(Request::StartCheck, WAIT).unwrap();
    assert_ne!(slow, first);
    has_begun.recv_timeout(WAIT).unwrap();
    let news = senders.lock().unwrap()[0].clone();
    assert!(news.send(progress(1)));
    assert_eq!(client.hear(&wake, by()).unwrap(), Heard::News(progress(1)));
    let other = wake.clone();
    let waking = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        other.wake();
    });
    // Without a deadline: only the wake can end it.
    assert_eq!(client.hear(&wake, None).unwrap(), Heard::Woken);
    waking.join().unwrap();
    let soon = Instant::now() + Duration::from_millis(50);
    assert_eq!(client.hear(&wake, Some(soon)).unwrap(), Heard::Late);
    assert!(news.send(progress(2)));
    assert_eq!(client.hear(&wake, by()).unwrap(), Heard::News(progress(2)));
    release.send(()).unwrap();
    assert_eq!(client.hear(&wake, by()).unwrap(), done(slow));

    // Many wakes are one, kept for the next wait.
    (0..3).for_each(|_| wake.wake());
    assert_eq!(client.hear(&wake, by()).unwrap(), Heard::Woken);
    assert_eq!(
        client.hear(&wake, Some(Instant::now())).unwrap(),
        Heard::Late
    );

    let leaving = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        server.stop();
    });
    let error = client.hear(&wake, None).unwrap_err();
    assert!(closing(&error, ClosingReason::ServiceStopping), "{error:?}");
    leaving.join().unwrap();
    assert!(matches!(client.hear(&wake, by()), Err(ClientError::Closed)));
    assert!(matches!(
        client.send(Request::Status, WAIT),
        Err(ClientError::Closed)
    ));
}

#[test]
fn a_wake_also_ends_a_wait_without_a_connection() {
    let wake = Wake::new().unwrap();
    wake.wake();
    assert!(wake.wait(None).unwrap());
    let soon = Instant::now() + Duration::from_millis(30);
    assert!(!wake.wait(Some(soon)).unwrap());
    let other = wake.clone();
    let waking = thread::spawn(move || other.wake());
    assert!(wake.wait(Some(Instant::now() + WAIT)).unwrap());
    waking.join().unwrap();
}

#[test]
fn a_panic_or_an_oversized_answer_is_reported() {
    let name = unique("panic");
    let handler = |request: &Request, _: Caller| match request {
        Request::Status => panic!("test panic in the handler"),
        Request::StartCheck => Response::Undone(vec![
            UndoResult {
                step: 1,
                failed: None
            };
            500_000
        ]),
        _ => Response::Done,
    };
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    let mut client = client(&name);
    for (request, error) in [
        (Request::Status, ErrorCode::Internal),
        (Request::StartCheck, ErrorCode::TooLarge),
    ] {
        assert_eq!(client.call(request, WAIT).unwrap(), Response::Error(error));
    }
    let limit = PageLimit::new(1).unwrap();
    let request = Request::Findings {
        cursor: None,
        limit,
    };
    assert_eq!(client.call(request, WAIT).unwrap(), Response::Done);
}

#[test]
fn another_version_is_told_ours() {
    let name = unique("version");
    let _server = Server::start(&name, done, Limits::default()).unwrap();
    let mut pipe = open(&name, CLIENT_ACCESS).unwrap();
    let theirs = br#"{"version":1}"#;
    pipe.write_all(&(theirs.len() as u32).to_le_bytes())
        .unwrap();
    pipe.write_all(theirs).unwrap();
    read_hello(&mut pipe).unwrap();
    assert!(ended(&mut pipe));
}

#[test]
fn stop_ends_everything_quickly() {
    let name = unique("stop");
    let big = |request: &Request, _: Caller| match request {
        Request::StartCheck => {
            thread::sleep(Duration::from_secs(8));
            Response::Done
        }
        _ => Response::Undone(vec![
            UndoResult {
                step: 1,
                failed: None
            };
            50_000
        ]),
    };
    let mut server = Server::start(&name, big, Limits::default()).unwrap();
    // Silent, halfway through a message, not reading, and waiting for a slow handler. These are
    // four, the most one user may have.
    let mut silent = open(&name, CLIENT_ACCESS).unwrap();
    let mut half = greeted(&name);
    half.write_all(&[20, 0, 0, 0, b'{']).unwrap();
    let mut deaf = greeted(&name);
    write_frame(&mut deaf, &status_call(), MAX_REQUEST_BYTES).unwrap();
    let mut waiting = greeted(&name);
    let slow = Call {
        id: 1,
        request: Request::StartCheck,
    };
    write_frame(&mut waiting, &slow, MAX_REQUEST_BYTES).unwrap();
    thread::sleep(Duration::from_millis(300));

    let begun = Instant::now();
    server.stop();
    assert!(
        begun.elapsed() < Duration::from_secs(2),
        "{:?}",
        begun.elapsed()
    );
    for pipe in [&mut silent, &mut half, &mut deaf, &mut waiting] {
        assert!(ended(pipe));
    }
    server.stop();
    drop((silent, half, deaf, waiting));
    // Every instance is gone: the name is free.
    let _again = Server::start(&name, done, Limits::default()).unwrap();
}

#[test]
fn half_an_answer_does_not_hold_the_client_until_its_deadline() {
    let name = unique("half-answer");
    let mut fake = FakeServer::new(&name);
    let serving = thread::spawn(move || {
        fake.send(&[20, 0, 0, 0, b'{']);
        fake
    });
    let mut client = Client::connect_expecting(&name, &user_sid()).unwrap();
    let _fake = serving.join().unwrap();
    let begun = Instant::now();
    let far = begun + Duration::from_secs(40);
    assert!(client.hear(&Wake::new().unwrap(), Some(far)).is_err());
    // A message that has begun gets 10 s.
    assert!(begun.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_false_server_is_told_nothing() {
    let name = unique("false");
    let fake = FakeServer::new(&name);
    let listening = thread::spawn(move || fake.received());
    assert!(matches!(
        Client::connect(&name),
        Err(ClientError::NotTheService)
    ));
    assert_eq!(listening.join().unwrap(), Vec::<u8>::new());
}

#[test]
fn only_a_local_pipe_name_is_accepted() {
    for name in [r"\\server\pipe\Tripwarden", r"C:\file", r"\\.\pipe\"] {
        assert!(
            Server::start(name, done, Limits::default()).is_err(),
            "{name}"
        );
        assert!(Client::connect(name).is_err(), "{name}");
    }
}

#[test]
fn replies_carry_the_number_of_their_request() {
    let name = unique("numbers");
    let _server = Server::start(&name, done, Limits::default()).unwrap();
    let mut pipe = greeted(&name);
    for id in [41, 7] {
        let call = Call {
            id,
            request: Request::Status,
        };
        write_frame(&mut pipe, &call, MAX_REQUEST_BYTES).unwrap();
    }
    for expected in [41, 7] {
        let reply: ServerMessage = read_frame(&mut pipe, 1024).unwrap().unwrap();
        assert!(matches!(reply, ServerMessage::Reply { id, .. } if id == expected));
    }
    write_hello(&mut pipe).unwrap();
    assert!(ended(&mut pipe), "a greeting is not a request");
}

fn closing(error: &ClientError, expected: ClosingReason) -> bool {
    matches!(error, ClientError::Closing(reason) if *reason == expected)
}

/// The answer to a request on a new connection, which shows that it was not refused.
fn served(name: &str) -> Result<Response, ClientError> {
    try_client(name)?.call(Request::Status, WAIT)
}

/// A raw connection that has had one answer: it holds a place.
fn try_answered(name: &str) -> Result<File, String> {
    let mut pipe = try_greeted(name)?;
    write_frame(&mut pipe, &status_call(), MAX_REQUEST_BYTES).map_err(|e| e.to_string())?;
    match next(&mut pipe) {
        Some(ServerMessage::Reply { .. }) => Ok(pipe),
        other => Err(format!("{other:?}")),
    }
}

fn next(pipe: &mut File) -> Option<ServerMessage> {
    read_frame(pipe, MAX_RESPONSE_BYTES).ok().flatten()
}

fn told(reason: ClosingReason) -> Option<ServerMessage> {
    Some(ServerMessage::News(News::Closing(reason)))
}

/// A new connection that is refused, and told why.
fn refused(name: &str) {
    let error = served(name).expect_err("refused");
    assert!(
        closing(&error, ClosingReason::TooManyConnections),
        "{error:?}"
    );
}

#[test]
fn a_refused_connection_is_greeted_and_told_why() {
    let name = unique("too-many");
    let limits = Limits {
        per_user: 1,
        ..Limits::default()
    };
    let (handler, seen) = Recorder::new();
    let _server = Server::start(&name, handler, limits).unwrap();
    let _held = client(&name);

    let mut client = client(&name);
    let error = client.call(Request::StartCheck, WAIT).unwrap_err();
    assert!(
        closing(&error, ClosingReason::TooManyConnections),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("too many connections"),
        "{error}"
    );
    assert!(matches!(
        client.call(Request::Status, WAIT),
        Err(ClientError::Closed)
    ));
    // Also to one that only listens, once the other has had its turn.
    let error = retry(|| match try_client(&name)?.news(WAIT) {
        Err(error @ ClientError::Closing(_)) => Ok(error),
        other => Err(other.map(drop).err().unwrap_or(ClientError::Closed)),
    });
    assert!(
        closing(&error, ClosingReason::TooManyConnections),
        "{error:?}"
    );
    assert!(seen.try_recv().is_err(), "a refused request arrived");
}

#[test]
fn a_refused_caller_that_stays_silent_is_soon_left() {
    let name = unique("refused-silent");
    let limits = Limits {
        per_user: 1,
        ..Limits::default()
    };
    let _server = Server::start(&name, done, limits).unwrap();
    let _held = client(&name);
    let begun = Instant::now();
    let mut silent = open(&name, CLIENT_ACCESS).unwrap();
    thread::sleep(Duration::from_millis(100));
    // Only one refused caller is talked to at a time: the others are cut at once.
    let mut other = open(&name, CLIENT_ACCESS).unwrap();
    assert!(ended(&mut other));
    assert!(begun.elapsed() < Duration::from_millis(800));
    assert!(ended(&mut silent));
    let waited = begun.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(3),
        "{waited:?}"
    );

    // One that greets and then never reads is left too.
    let mut deaf = retry(|| try_greeted(&name));
    thread::sleep(Duration::from_millis(1500));
    assert!(ended(&mut deaf));
    retry(|| match served(&name) {
        Err(error @ ClientError::Closing(_)) => Ok(error),
        other => Err(format!("{other:?}")),
    });
}

// All the clients of this process are one account: what is checked is that an instance is left
// listening for another one, however many refused callers there are.
#[test]
fn many_refused_callers_leave_instances_listening() {
    let name = unique("crowd");
    let limits = Limits {
        connections: 4,
        per_user: 2,
        reserved: 2,
        ..Limits::default()
    };
    let _server = Server::start(&name, done, limits).unwrap();
    let _held = [client(&name), client(&name)];
    let over = Arc::new(AtomicBool::new(false));
    let crowd: Vec<_> = (0..8)
        .map(|_| {
            let (name, over) = (name.clone(), Arc::clone(&over));
            thread::spawn(move || {
                while !over.load(Ordering::SeqCst) {
                    // Connects, says nothing and waits to be thrown out.
                    if let Ok(mut pipe) = open(&name, CLIENT_ACCESS) {
                        ended(&mut pipe);
                    }
                }
            })
        })
        .collect();
    thread::sleep(Duration::from_millis(300));
    let mut slowest = Duration::ZERO;
    for _ in 0..30 {
        let begun = Instant::now();
        drop(open(&name, CLIENT_ACCESS).unwrap());
        slowest = slowest.max(begun.elapsed());
        thread::sleep(Duration::from_millis(50));
    }
    over.store(true, Ordering::SeqCst);
    for attacker in crowd {
        attacker.join().unwrap();
    }
    assert!(slowest < Duration::from_millis(500), "{slowest:?}");
}

#[test]
fn too_much_news_during_a_request_is_told_to_the_waiting_call() {
    let name = unique("news-while-asking");
    let (begun, has_begun) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let senders: Arc<Mutex<Vec<NewsSender>>> = Arc::default();
    let handler = Slow {
        begun,
        release: Mutex::new(released),
        senders: Arc::clone(&senders),
    };
    let _server = Server::start(&name, handler, Limits::default()).unwrap();
    let mut client = client(&name);
    client.call(Request::Subscribe, WAIT).unwrap();
    let asking = thread::spawn(move || client.call(Request::StartCheck, 2 * WAIT));
    has_begun.recv_timeout(WAIT).unwrap();
    let sender = senders.lock().unwrap()[0].clone();
    let sent = (0..1_000_000)
        .take_while(|&i| sender.send(progress(i)))
        .count();
    assert!(sent < 1_000_000);
    let error = asking.join().unwrap().unwrap_err();
    assert!(closing(&error, ClosingReason::TooMuchNews), "{error:?}");
    release.send(()).unwrap();
}

#[test]
fn a_subscriber_that_never_reads_is_not_waited_for() {
    let name = unique("deaf-news");
    let limits = Limits {
        per_user: 1,
        ..Limits::default()
    };
    let (handler, _seen) = Recorder::new();
    let senders = Arc::clone(&handler.senders);
    let _server = Server::start(&name, handler, limits).unwrap();
    let mut deaf = greeted(&name);
    let subscribe = Call {
        id: 1,
        request: Request::Subscribe,
    };
    write_frame(&mut deaf, &subscribe, MAX_REQUEST_BYTES).unwrap();
    let sender = retry(|| senders.lock().unwrap().first().cloned().ok_or("none yet"));
    let begun = Instant::now();
    let sent = (0..1_000_000)
        .take_while(|&i| sender.send(progress(i)))
        .count();
    assert!(sent < 1_000_000);
    retry(|| served(&name));
    // Far less than the 10 s that a message may take.
    assert!(begun.elapsed() < Duration::from_secs(3));
}

/// An answer far larger than what the pipe holds.
fn large(_: &Request, _: Caller) -> Response {
    Response::Undone(vec![
        UndoResult {
            step: 1,
            failed: None
        };
        50_000
    ])
}

#[test]
fn a_message_being_read_when_the_service_stops_is_finished_first() {
    let name = unique("finish");
    let mut server = Server::start(&name, large, Limits::default()).unwrap();
    let mut pipe = greeted(&name);
    write_frame(&mut pipe, &status_call(), MAX_REQUEST_BYTES).unwrap();
    sending(&pipe);
    let stopping = thread::spawn(move || server.stop());
    thread::sleep(Duration::from_millis(100));
    assert!(matches!(next(&mut pipe), Some(ServerMessage::Reply { .. })));
    assert_eq!(next(&mut pipe), told(ClosingReason::ServiceStopping));
    drop(pipe);
    stopping.join().unwrap();
}

#[test]
fn nothing_follows_a_message_cut_halfway() {
    let name = unique("cut");
    let limits = Limits {
        message: Duration::from_millis(500),
        ..Limits::default()
    };
    let mut server = Server::start(&name, large, limits).unwrap();
    let mut pipe = greeted(&name);
    write_frame(&mut pipe, &status_call(), MAX_REQUEST_BYTES).unwrap();
    sending(&pipe);
    // Stops while the answer is being written, which its own limit then cuts.
    let stopping = thread::spawn(move || server.stop());
    thread::sleep(Duration::from_millis(700));
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(read @ 1..) = pipe.read(&mut buffer) {
        bytes.extend_from_slice(&buffer[..read]);
    }
    stopping.join().unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("closing"));
}

#[test]
fn every_caller_is_told_that_the_service_stops() {
    let name = unique("stopping");
    let limits = Limits {
        per_user: 8,
        reserved: 0,
        ..Limits::default()
    };
    let (begun, has_begun) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let handler = Slow {
        begun,
        release: Mutex::new(released),
        senders: Arc::default(),
    };
    let mut server = Server::start(&name, handler, limits).unwrap();
    let listening: Vec<_> = (0..3)
        .map(|_| {
            let mut client = client(&name);
            client.call(Request::Subscribe, WAIT).unwrap();
            thread::spawn(move || client.news(2 * WAIT).unwrap_err())
        })
        .collect();
    let mut asking = client(&name);
    let asking = thread::spawn(move || asking.call(Request::StartCheck, 2 * WAIT).unwrap_err());
    // Has a read under way and is busy elsewhere: it learns why at its next call.
    let mut away = client(&name);
    away.call(Request::Subscribe, WAIT).unwrap();
    assert_eq!(away.news(Duration::from_millis(50)).unwrap(), None);
    let mut silent = open(&name, CLIENT_ACCESS).unwrap();
    let mut deaf = greeted(&name);
    has_begun.recv_timeout(WAIT).unwrap();
    thread::sleep(Duration::from_millis(200));

    let stopped = Instant::now();
    server.stop();
    let took = stopped.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    for told in listening.into_iter().chain([asking]) {
        let error = told.join().unwrap();
        assert!(closing(&error, ClosingReason::ServiceStopping), "{error:?}");
    }
    let error = away.call(Request::Status, WAIT).unwrap_err();
    assert!(closing(&error, ClosingReason::ServiceStopping), "{error:?}");
    assert!(ended(&mut silent));
    assert!(ended(&mut deaf));
    drop(release);
}

fn status_call() -> Call {
    Call {
        id: 1,
        request: Request::Status,
    }
}

fn progress(done: u32) -> News {
    News::CheckProgress { done, total: 100 }
}
