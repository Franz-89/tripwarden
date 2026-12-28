//! Downloads the hash list and the published rules over HTTPS with WinHTTP.
//!
//! The address of the hash list holds the user's key: it goes to WinHTTP and nowhere else, no
//! redirect is followed and no error carries more than a kind or a status. The rules are public
//! and their publisher redirects: each step is followed here, only to an allowed address. WinHTTP
//! itself never follows one.
//!
//! WinHTTP is used asynchronously, so that one limit on the whole download holds whatever the
//! server does: the thread waits for each step with what is left of the time, and closing the
//! request stops whatever WinHTTP is still doing.

use std::ffi::c_void;
use std::io::{self, Write};
use std::ptr;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use tripwarden_intel::{Download, DownloadError, Fetch, ListUrl, is_allowed_address};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
use windows_sys::Win32::Networking::WinHttp::*;

/// Longest time for each step and for the whole.
#[derive(Clone, Copy)]
struct Limits {
    resolve: Duration,
    connect: Duration,
    send: Duration,
    receive: Duration,
    whole: Duration,
}

const LIMITS: Limits = Limits {
    resolve: Duration::from_secs(30),
    connect: Duration::from_secs(30),
    send: Duration::from_secs(30),
    receive: Duration::from_secs(60),
    whole: Duration::from_secs(30 * 60),
};

/// The rules are a few megabytes.
const RULES_LIMITS: Limits = Limits {
    whole: Duration::from_secs(10 * 60),
    ..LIMITS
};

/// Most redirects followed for one download.
const MAX_REDIRECTS: usize = 5;
/// Longest address accepted from a redirect, in UTF-16 units; the signed ones are about 1,000.
const MAX_LOCATION: usize = 8 << 10;

/// Most bytes read at once, and so most of the body held in memory.
const BLOCK: usize = 64 << 10;
/// Longest header read, where only short ones are of use.
const SHORT_HEADER: usize = 63;

/// Where to ask. It holds the user's key, so it has no `Debug`.
struct Address {
    secure: bool,
    host: String,
    port: u16,
    path: String,
}

/// Downloads over HTTPS.
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpsDownload;

impl Download for HttpsDownload {
    fn download(&mut self, url: &ListUrl, out: &mut dyn Write) -> Result<(), DownloadError> {
        get(url.expose(), out, &LIMITS)
    }
}

/// Downloads the published rules over HTTPS, following redirects to allowed addresses.
#[derive(Debug, Clone, Copy, Default)]
pub struct RulesDownload;

impl Fetch for RulesDownload {
    fn fetch(&mut self, url: &str, out: &mut dyn Write) -> Result<(), DownloadError> {
        follow(url, out, &RULES_LIMITS, |address| address)
    }
}

/// Fetches `url` and what it redirects to, each only when [`is_allowed_address`] accepts it, all
/// within one time limit. `to` gives where to connect for an accepted address: only tests change
/// it.
fn follow(
    url: &str,
    out: &mut dyn Write,
    limits: &Limits,
    to: impl Fn(Address) -> Address,
) -> Result<(), DownloadError> {
    let deadline = Instant::now() + limits.whole;
    let mut url = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let address = Some(url.as_str())
            .filter(|url| is_allowed_address(url))
            .and_then(parse)
            .ok_or(DownloadError::Network(io::ErrorKind::InvalidInput))?;
        match ask(&to(address), out, limits, deadline, true)? {
            Some(next) => url = next,
            None => return Ok(()),
        }
    }
    Err(DownloadError::Network(io::ErrorKind::InvalidData))
}

/// Fetches an `https://` address; anything else is refused before any connection.
fn get(url: &str, out: &mut dyn Write, limits: &Limits) -> Result<(), DownloadError> {
    let address = parse(url).ok_or(DownloadError::Network(io::ErrorKind::InvalidInput))?;
    fetch(&address, out, limits)
}

/// Takes apart `https://host[:port][/path]`, and nothing else.
fn parse(url: &str) -> Option<Address> {
    let rest = url.strip_prefix("https://")?;
    if !rest
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'#')
    {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse().ok().filter(|&port| port != 0)?),
        None => (authority, 443),
    };
    let named = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-';
    if host.is_empty() || !host.bytes().all(named) {
        return None;
    }
    Some(Address {
        secure: true,
        host: host.to_owned(),
        port,
        path: path.to_owned(),
    })
}

/// Fetches an address already taken apart. Only tests ask for one without TLS.
fn fetch(address: &Address, out: &mut dyn Write, limits: &Limits) -> Result<(), DownloadError> {
    let deadline = Instant::now() + limits.whole;
    ask(address, out, limits, deadline, false).map(drop)
}

/// Asks for one address. With `redirects`, a redirect gives its target and writes nothing;
/// without, it is a status like any other.
fn ask(
    address: &Address,
    out: &mut dyn Write,
    limits: &Limits,
    deadline: Instant,
    redirects: bool,
) -> Result<Option<String>, DownloadError> {
    let agent = wide("Tripwarden");
    // SAFETY: a NUL-terminated name; no proxy is named.
    let session = Internet::new(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            ptr::null(),
            ptr::null(),
            WINHTTP_FLAG_ASYNC,
        )
    })?;
    let milliseconds = |limit: Duration| i32::try_from(limit.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: the session is open.
    check(unsafe {
        WinHttpSetTimeouts(
            session.0,
            milliseconds(limits.resolve),
            milliseconds(limits.connect),
            milliseconds(limits.send),
            milliseconds(limits.receive),
        )
    })?;
    session.set(
        WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    )?;

    let host = wide(&address.host);
    // SAFETY: the session is open and the name NUL-terminated.
    let connection =
        Internet::new(unsafe { WinHttpConnect(session.0, host.as_ptr(), address.port, 0) })?;
    let (verb, path) = (wide("GET"), wide(&address.path));
    let flags = if address.secure {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    // SAFETY: the connection is open and the strings NUL-terminated; no version, referrer or
    // accepted types are given.
    let request = Internet::new(unsafe {
        WinHttpOpenRequest(
            connection.0,
            verb.as_ptr(),
            path.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        )
    })?;
    request.set(
        WINHTTP_OPTION_DISABLE_FEATURE,
        WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION,
    )?;
    request.set(
        WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
    )?;
    // Never the credentials of the account that runs this.
    request.set(
        WINHTTP_OPTION_AUTOLOGON_POLICY,
        WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
    )?;
    if address.secure {
        request.set(WINHTTP_OPTION_ENABLE_FEATURE, WINHTTP_ENABLE_SSL_REVOCATION)?;
    }
    Request::new(request, deadline, limits.receive)?.run(out, redirects)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// The error of the last call, which failed.
fn last_error() -> DownloadError {
    // SAFETY: no arguments.
    network(unsafe { GetLastError() })
}

fn check(done: i32) -> Result<(), DownloadError> {
    if done == 0 { Err(last_error()) } else { Ok(()) }
}

/// What a WinHTTP error says, with no text: that could hold the address.
fn network(code: u32) -> DownloadError {
    DownloadError::Network(match code {
        ERROR_WINHTTP_TIMEOUT => io::ErrorKind::TimedOut,
        ERROR_WINHTTP_NAME_NOT_RESOLVED => io::ErrorKind::HostUnreachable,
        ERROR_WINHTTP_CANNOT_CONNECT => io::ErrorKind::ConnectionRefused,
        ERROR_WINHTTP_CONNECTION_ERROR => io::ErrorKind::ConnectionAborted,
        ERROR_WINHTTP_SECURE_FAILURE
        | ERROR_WINHTTP_SECURE_CHANNEL_ERROR
        | ERROR_WINHTTP_INVALID_SERVER_RESPONSE => io::ErrorKind::InvalidData,
        _ => io::ErrorKind::Other,
    })
}

/// A WinHTTP handle, closed on drop.
struct Internet(*mut c_void);

impl Internet {
    /// Takes a handle just returned, or the error that left none.
    fn new(handle: *mut c_void) -> Result<Self, DownloadError> {
        if handle.is_null() {
            return Err(last_error());
        }
        Ok(Self(handle))
    }

    fn set(&self, option: u32, value: u32) -> Result<(), DownloadError> {
        // SAFETY: the handle is open and the value is as long as stated.
        check(unsafe {
            WinHttpSetOption(
                self.0,
                option,
                (&raw const value).cast(),
                size_of::<u32>() as u32,
            )
        })
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        // SAFETY: open, and closed once.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// What WinHTTP tells about the step that was asked for.
enum Event {
    /// The request has left; `Sent` may come only with the answer.
    Written,
    Sent,
    Headers,
    Available(u32),
    Read(u32),
    Failed(u32),
}

/// Passes what WinHTTP says to the thread that waits.
///
/// # Safety
/// Called by WinHTTP only, for a request whose context is zero or a `Box<Sender<Event>>` that
/// nothing else frees.
unsafe extern "system" fn on_status(
    _: *mut c_void,
    context: usize,
    status: u32,
    information: *mut c_void,
    length: u32,
) {
    let sender = context as *mut Sender<Event>;
    if sender.is_null() {
        return;
    }
    let event = match status {
        WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING => {
            // SAFETY: the last call for this handle, so the box is freed once and not used again.
            drop(unsafe { Box::from_raw(sender) });
            return;
        }
        WINHTTP_CALLBACK_STATUS_REQUEST_SENT => Event::Written,
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE => Event::Sent,
        WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE => Event::Headers,
        // SAFETY: with this status the information is the number of bytes.
        WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE => {
            Event::Available(unsafe { *information.cast::<u32>() })
        }
        WINHTTP_CALLBACK_STATUS_READ_COMPLETE => Event::Read(length),
        // SAFETY: with this status the information is a result.
        WINHTTP_CALLBACK_STATUS_REQUEST_ERROR => {
            Event::Failed(unsafe { (*information.cast::<WINHTTP_ASYNC_RESULT>()).dwError })
        }
        _ => return,
    };
    // SAFETY: the box lives until the handle is closing, which is after this call.
    let _ = unsafe { &*sender }.send(event);
}

/// A request under way. Dropping it closes the handle and returns when WinHTTP is done with it,
/// and so with `buffer`.
struct Request {
    handle: *mut c_void,
    /// The address of the sender, which `WinHttpSendRequest` sets as the context once more.
    context: usize,
    events: Receiver<Event>,
    buffer: Vec<u8>,
    deadline: Instant,
    /// Longest silence of the server.
    receive: Duration,
}

impl Request {
    fn new(handle: Internet, deadline: Instant, receive: Duration) -> Result<Self, DownloadError> {
        let (sender, events) = mpsc::channel::<Event>();
        let context = Box::into_raw(Box::new(sender)) as usize;
        let flags = WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS;
        // SAFETY: the handle is open and the value is as long as stated.
        let mut ready = unsafe {
            WinHttpSetOption(
                handle.0,
                WINHTTP_OPTION_CONTEXT_VALUE,
                (&raw const context).cast(),
                size_of::<usize>() as u32,
            )
        } != 0;
        if ready {
            // SAFETY: the context is what `on_status` expects.
            let previous = unsafe { WinHttpSetStatusCallback(handle.0, Some(on_status), flags, 0) };
            // `WINHTTP_INVALID_STATUS_CALLBACK` is -1.
            ready = previous.map(|previous| previous as usize) != Some(usize::MAX);
        }
        if !ready {
            let error = last_error();
            // SAFETY: without the callback, nothing else frees the box.
            drop(unsafe { Box::from_raw(context as *mut Sender<Event>) });
            return Err(error);
        }
        let request = Self {
            handle: handle.0,
            context,
            events,
            buffer: vec![0; BLOCK],
            deadline,
            receive,
        };
        // Closed by `Request` from here on.
        std::mem::forget(handle);
        Ok(request)
    }

    /// Waits for the step that was asked for, at most `limit` and what is left for the whole.
    /// Once the request has left, the server has the receive limit to answer: the one of WinHTTP
    /// does not hold for the headers of an asynchronous request.
    fn wait(&self, mut limit: Duration) -> Result<Event, DownloadError> {
        let timed_out = || DownloadError::Network(io::ErrorKind::TimedOut);
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            match self.events.recv_timeout(left.min(limit)) {
                Ok(Event::Written) => limit = self.receive,
                Ok(Event::Failed(code)) => return Err(network(code)),
                Ok(event) => return Ok(event),
                Err(RecvTimeoutError::Timeout) => return Err(timed_out()),
                Err(RecvTimeoutError::Disconnected) => return Err(unexpected()),
            }
        }
    }

    fn run(
        mut self,
        out: &mut dyn Write,
        redirects: bool,
    ) -> Result<Option<String>, DownloadError> {
        // SAFETY: the handle is open; there are no more headers and no body.
        check(unsafe {
            WinHttpSendRequest(self.handle, ptr::null(), 0, ptr::null(), 0, 0, self.context)
        })?;
        let Event::Sent = self.wait(Duration::MAX)? else {
            return Err(unexpected());
        };
        // SAFETY: the request was sent.
        check(unsafe { WinHttpReceiveResponse(self.handle, ptr::null_mut()) })?;
        let Event::Headers = self.wait(self.receive)? else {
            return Err(unexpected());
        };
        match self.status()? {
            200 => {}
            301 | 302 | 303 | 307 | 308 if redirects => {
                return self
                    .header(WINHTTP_QUERY_LOCATION, MAX_LOCATION)?
                    .filter(|location| !location.is_empty())
                    .map(Some)
                    .ok_or(DownloadError::Network(io::ErrorKind::InvalidData));
            }
            401 | 403 => return Err(DownloadError::Rejected),
            429 => {
                let retry_after_seconds = self
                    .header(WINHTTP_QUERY_RETRY_AFTER, SHORT_HEADER)?
                    .and_then(|text| number(&text));
                return Err(DownloadError::RateLimited {
                    retry_after_seconds,
                });
            }
            status => return Err(DownloadError::Status(status)),
        }
        self.body(out).map(|()| None)
    }

    fn body(&mut self, out: &mut dyn Write) -> Result<(), DownloadError> {
        let chunked = self
            .header(WINHTTP_QUERY_TRANSFER_ENCODING, SHORT_HEADER)?
            .is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"));
        // A body that ends only when the connection does cannot be told from one that was cut.
        let expected = if chunked {
            None
        } else {
            let length = self
                .header(WINHTTP_QUERY_CONTENT_LENGTH, SHORT_HEADER)?
                .and_then(|text| number(&text));
            Some(length.ok_or(DownloadError::Network(io::ErrorKind::InvalidData))?)
        };
        let mut received = 0u64;
        loop {
            // SAFETY: the response has arrived; the number comes with the event.
            check(unsafe { WinHttpQueryDataAvailable(self.handle, ptr::null_mut()) })?;
            let Event::Available(available) = self.wait(self.receive)? else {
                return Err(unexpected());
            };
            if available == 0 {
                break;
            }
            let wanted = available.min(BLOCK as u32);
            // SAFETY: the buffer holds `BLOCK` bytes, is not touched until the read completes,
            // and is freed only after the handle has closed.
            check(unsafe {
                WinHttpReadData(
                    self.handle,
                    self.buffer.as_mut_ptr().cast(),
                    wanted,
                    ptr::null_mut(),
                )
            })?;
            let Event::Read(read) = self.wait(self.receive)? else {
                return Err(unexpected());
            };
            if read == 0 {
                break;
            }
            let block = self.buffer.get(..read as usize).ok_or_else(unexpected)?;
            out.write_all(block).map_err(DownloadError::Write)?;
            received += u64::from(read);
        }
        if expected.is_some_and(|expected| expected != received) {
            return Err(DownloadError::Network(io::ErrorKind::UnexpectedEof));
        }
        out.flush().map_err(DownloadError::Write)
    }

    fn status(&self) -> Result<u16, DownloadError> {
        let mut status = 0u32;
        let mut length = size_of::<u32>() as u32;
        // SAFETY: the value is as long as stated.
        check(unsafe {
            WinHttpQueryHeaders(
                self.handle,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&raw mut status).cast(),
                &mut length,
                ptr::null_mut(),
            )
        })?;
        u16::try_from(status).map_err(|_| unexpected())
    }

    /// A header of the response of at most `longest` units; a longer one is empty.
    fn header(&self, query: u32, longest: usize) -> Result<Option<String>, DownloadError> {
        // One more for the terminator.
        let mut text = vec![0u16; longest + 1];
        let mut length = size_of_val(text.as_slice()) as u32;
        // SAFETY: the buffer is as long as stated, in bytes.
        let done = unsafe {
            WinHttpQueryHeaders(
                self.handle,
                query,
                ptr::null(),
                text.as_mut_ptr().cast(),
                &mut length,
                ptr::null_mut(),
            )
        };
        if done != 0 {
            let text = text.get(..length as usize / 2).ok_or_else(unexpected)?;
            return Ok(Some(String::from_utf16_lossy(text)));
        }
        // SAFETY: the error of the call above.
        match unsafe { GetLastError() } {
            ERROR_WINHTTP_HEADER_NOT_FOUND => Ok(None),
            ERROR_INSUFFICIENT_BUFFER => Ok(Some(String::new())),
            code => Err(network(code)),
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // SAFETY: open, and closed once.
        unsafe { WinHttpCloseHandle(self.handle) };
        // The sender is dropped with the last call for the handle: until then WinHTTP may still
        // write into the buffer.
        while self.events.recv().is_ok() {}
    }
}

/// Something that WinHTTP is not expected to do.
fn unexpected() -> DownloadError {
    DownloadError::Network(io::ErrorKind::Other)
}

/// Digits only.
fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    use super::*;

    const PATH: &str = "/v2/secret-key-value/list.zip";

    const QUICK: Limits = Limits {
        resolve: Duration::from_secs(5),
        connect: Duration::from_secs(5),
        send: Duration::from_secs(5),
        receive: Duration::from_secs(5),
        whole: Duration::from_secs(10),
    };

    /// Answers one connection with `answer`, and gives what was asked.
    fn server(
        answer: impl FnOnce(&mut TcpStream) + Send + 'static,
    ) -> (Address, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = local(listener.local_addr().unwrap().port());
        let serving = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                request.push(byte[0]);
            }
            answer(&mut stream);
            // An orderly end, after all that was sent.
            let _ = stream.shutdown(Shutdown::Write);
            while matches!(stream.read(&mut byte), Ok(1..)) {}
            String::from_utf8_lossy(&request).into_owned()
        });
        (address, serving)
    }

    fn local(port: u16) -> Address {
        Address {
            secure: false,
            host: "127.0.0.1".into(),
            port,
            path: PATH.into(),
        }
    }

    /// Asks a server that sends exactly `answer`.
    fn answered(answer: &str) -> (Result<(), DownloadError>, Vec<u8>, String) {
        let answer = answer.as_bytes().to_vec();
        let (address, serving) = server(move |stream| {
            let _ = stream.write_all(&answer);
        });
        let mut body = Vec::new();
        let result = fetch(&address, &mut body, &QUICK);
        (result, body, serving.join().unwrap())
    }

    fn failed(answer: &str) -> DownloadError {
        let error = answered(answer).0.expect_err(answer);
        assert!(!format!("{error:?}").contains("secret"));
        error
    }

    fn status(line: &str, headers: &str) -> DownloadError {
        failed(&format!(
            "HTTP/1.1 {line}\r\n{headers}Content-Length: 4\r\nConnection: close\r\n\r\nnope"
        ))
    }

    #[test]
    fn gets_a_body_and_says_nothing_about_this_pc() {
        let (result, body, request) = answered("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        result.unwrap();
        assert_eq!(body, b"hello");
        assert!(request.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
        assert!(request.contains("\r\nUser-Agent: Tripwarden\r\n"));
        for header in ["Cookie", "Authorization", "Referer"] {
            assert!(!request.contains(header), "{header}");
        }
    }

    #[test]
    fn streams_a_large_body_in_blocks() {
        struct Blocks(Vec<u8>, usize);
        impl Write for Blocks {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                self.1 = self.1.max(buffer.len());
                self.0.write(buffer)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let sent: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let body = sent.clone();
        let (address, serving) = server(move |stream| {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        });
        let mut out = Blocks(Vec::new(), 0);
        fetch(&address, &mut out, &QUICK).unwrap();
        serving.join().unwrap();
        assert!(out.0 == sent);
        assert!(out.1 <= BLOCK);
    }

    #[test]
    fn gets_a_chunked_body() {
        let (result, body, _) = answered(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        );
        result.unwrap();
        assert_eq!(body, b"abcde");
    }

    #[test]
    fn a_body_that_is_cut_or_of_unknown_length_is_an_error() {
        for answer in [
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello",
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Le",
            "",
        ] {
            let error = failed(answer);
            assert!(
                matches!(error, DownloadError::Network(_)),
                "{answer:?}: {error:?}"
            );
        }
    }

    #[test]
    fn reports_statuses() {
        for line in ["401 Unauthorized", "403 Forbidden"] {
            let error = status(line, "WWW-Authenticate: NTLM\r\n");
            assert!(matches!(error, DownloadError::Rejected), "{error:?}");
        }
        for (header, expected) in [
            ("Retry-After: 120\r\n", Some(120)),
            ("Retry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\n", None),
            ("Retry-After: -5\r\n", None),
            ("Retry-After: +5\r\n", None),
            ("Retry-After: soon\r\n", None),
            ("", None),
        ] {
            let error = status("429 Too Many Requests", header);
            assert!(
                matches!(error, DownloadError::RateLimited { retry_after_seconds }
                    if retry_after_seconds == expected),
                "{header:?}: {error:?}"
            );
        }
        for (line, code) in [
            ("204 No Content", 204),
            ("404 Not Found", 404),
            ("500 No", 500),
        ] {
            let error = status(line, "");
            assert!(matches!(error, DownloadError::Status(found) if found == code));
        }
    }

    #[test]
    fn follows_no_redirect() {
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        other.set_nonblocking(true).unwrap();
        let port = other.local_addr().unwrap().port();
        for code in [301, 302, 303, 307, 308] {
            let location = format!("Location: http://127.0.0.1:{port}/elsewhere\r\n");
            let error = status(&format!("{code} Moved"), &location);
            assert!(matches!(error, DownloadError::Status(found) if found == code));
        }
        assert_eq!(
            other.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// Sends `start`, then `piece` again and again until the client is gone.
    fn drip(start: &'static str, piece: &'static str, limits: Limits) {
        let (address, serving) = server(move |stream| {
            let _ = stream.write_all(start.as_bytes());
            let begun = Instant::now();
            while begun.elapsed() < Duration::from_secs(20) {
                thread::sleep(Duration::from_millis(100));
                if stream.write_all(piece.as_bytes()).is_err() {
                    break;
                }
            }
        });
        let begun = Instant::now();
        let error = fetch(&address, &mut Vec::new(), &limits).unwrap_err();
        let took = begun.elapsed();
        assert!(
            matches!(error, DownloadError::Network(io::ErrorKind::TimedOut)),
            "{start:?}: {error:?}"
        );
        assert!(took < Duration::from_secs(5), "{start:?}: {took:?}");
        serving.join().unwrap();
    }

    #[test]
    fn a_slow_server_cannot_hold_the_thread() {
        let limits = Limits {
            whole: Duration::from_secs(1),
            ..QUICK
        };
        drip(
            "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n",
            "x",
            limits,
        );
        drip("HTTP/1.1 200 OK\r\nX-Slow: ", "x", limits);
        drip(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;x=",
            "x",
            limits,
        );
    }

    #[test]
    fn a_silent_server_meets_the_receive_limit() {
        let limits = Limits {
            receive: Duration::from_millis(500),
            ..QUICK
        };
        for start in ["", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx"] {
            let (address, serving) = server(move |stream| {
                let _ = stream.write_all(start.as_bytes());
                thread::sleep(Duration::from_secs(3));
            });
            let begun = Instant::now();
            let error = fetch(&address, &mut Vec::new(), &limits).unwrap_err();
            assert!(begun.elapsed() < Duration::from_millis(2500), "{start:?}");
            assert!(
                matches!(error, DownloadError::Network(io::ErrorKind::TimedOut)),
                "{start:?}: {error:?}"
            );
            serving.join().unwrap();
        }
    }

    #[test]
    fn gives_back_the_error_of_the_output() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "the disk of this test",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (address, serving) = server(|stream| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        });
        let error = fetch(&address, &mut Full, &QUICK).unwrap_err();
        serving.join().unwrap();
        assert!(matches!(&error, DownloadError::Write(source)
            if source.to_string() == "the disk of this test"));
    }

    #[test]
    fn a_closed_port_is_a_network_error() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let error = fetch(&local(port), &mut Vec::new(), &QUICK).unwrap_err();
        assert!(matches!(error, DownloadError::Network(_)), "{error:?}");
    }

    #[test]
    fn only_https_leaves_this_computer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        for url in [
            format!("http://127.0.0.1:{port}/secret"),
            format!("ftp://127.0.0.1:{port}/secret"),
            format!("127.0.0.1:{port}/secret"),
            format!("https://user@127.0.0.1:{port}/secret"),
            format!("https://127.0.0.1:{port}?secret"),
            "https:///secret".into(),
            "https://127.0.0.1:0x/secret".into(),
            String::new(),
        ] {
            let error = get(&url, &mut Vec::new(), &QUICK).unwrap_err();
            assert!(matches!(
                error,
                DownloadError::Network(io::ErrorKind::InvalidInput)
            ));
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// Answers one connection with each answer, in turn, after `pause`. Gives the request lines,
    /// and the listener to see that nobody else has come.
    fn chain(
        answers: Vec<String>,
        pause: Duration,
    ) -> (u16, JoinHandle<(Vec<String>, TcpListener)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = thread::spawn(move || {
            let mut asked = Vec::new();
            // Kept open: closing with something unread would cut the answer short.
            let mut streams = Vec::new();
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                    request.push(byte[0]);
                }
                let request = String::from_utf8_lossy(&request);
                asked.push(request.lines().next().unwrap_or_default().to_owned());
                thread::sleep(pause);
                let _ = stream.write_all(answer.as_bytes());
                streams.push(stream);
            }
            (asked, listener)
        });
        (port, serving)
    }

    fn redirect(code: u16, location: &str) -> String {
        format!(
            "HTTP/1.1 {code} Moved\r\nLocation: {location}\r\nContent-Length: 4\r\n\
             Connection: close\r\n\r\nnope"
        )
    }

    const FOUND: &str = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nrules";
    const FIRST: &str = "https://github.com/secret/first";

    /// Follows from `first`, with the server on `port` standing in for every allowed host.
    fn followed(port: u16, first: &str, limits: &Limits) -> (Result<(), DownloadError>, Vec<u8>) {
        let mut body = Vec::new();
        let result = follow(first, &mut body, limits, |address| Address {
            path: address.path,
            ..local(port)
        });
        (result, body)
    }

    /// The error of a chain that ends at the last answer: nothing was written and nothing else
    /// was asked.
    fn stopped(answers: Vec<String>) -> io::ErrorKind {
        let count = answers.len();
        let (port, serving) = chain(answers, Duration::ZERO);
        let (result, body) = followed(port, FIRST, &QUICK);
        let (asked, listener) = serving.join().unwrap();
        assert_eq!(asked.len(), count);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(body.is_empty());
        let error = result.unwrap_err();
        assert!(!format!("{error:?}").contains("secret"), "{error:?}");
        match error {
            DownloadError::Network(kind) => kind,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn follows_a_chain_of_allowed_redirects() {
        let signed = format!("/asset?sig={}", "a%2F".repeat(500));
        let (port, serving) = chain(
            vec![
                redirect(301, "https://github.com/two"),
                redirect(
                    302,
                    &format!("https://release-assets.githubusercontent.com{signed}"),
                ),
                redirect(303, "https://objects.githubusercontent.com/four"),
                redirect(307, "https://github.com/five"),
                redirect(308, "https://github.com/six"),
                FOUND.into(),
            ],
            Duration::ZERO,
        );
        let (result, body) = followed(port, FIRST, &QUICK);
        result.unwrap();
        assert_eq!(body, b"rules");
        let paths = ["/secret/first", "/two", &signed, "/four", "/five", "/six"];
        let expected = paths.map(|path| format!("GET {path} HTTP/1.1"));
        assert_eq!(serving.join().unwrap().0, expected);
    }

    #[test]
    fn a_chain_of_more_than_five_redirects_is_given_up() {
        let answers = vec![redirect(302, "https://github.com/secret"); 6];
        assert_eq!(stopped(answers), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_redirect_elsewhere_is_refused() {
        for location in [
            "http://github.com/secret",
            "https://github.com.secret.invalid/a",
            "https://secret@github.com/a",
            "https://github.com:444/secret",
            "/secret",
            "//github.com/secret",
        ] {
            let answers = vec![redirect(302, location)];
            assert_eq!(stopped(answers), io::ErrorKind::InvalidInput, "{location}");
        }
    }

    #[test]
    fn a_redirect_without_a_usable_address_is_an_error() {
        let none = "HTTP/1.1 302 Moved\r\nContent-Length: 0\r\n\r\n".to_owned();
        let long = redirect(302, &format!("https://github.com/{}", "a".repeat(20_000)));
        for answer in [none, redirect(302, ""), long] {
            assert_eq!(stopped(vec![answer]), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn the_first_address_must_be_allowed_too() {
        for first in ["https://secret.invalid/a", "http://github.com/secret"] {
            let error = follow(first, &mut Vec::new(), &QUICK, |_| panic!("asked")).unwrap_err();
            assert!(matches!(
                error,
                DownloadError::Network(io::ErrorKind::InvalidInput)
            ));
        }
    }

    #[test]
    fn one_time_limit_holds_for_the_whole_chain() {
        let limits = Limits {
            whole: Duration::from_millis(1500),
            ..QUICK
        };
        // Each step alone is well within it.
        let (port, _serving) = chain(
            vec![redirect(302, "https://github.com/next"); 4],
            Duration::from_millis(600),
        );
        let begun = Instant::now();
        let (result, _) = followed(port, FIRST, &limits);
        assert!(begun.elapsed() < Duration::from_millis(2300));
        assert!(matches!(
            result,
            Err(DownloadError::Network(io::ErrorKind::TimedOut))
        ));
    }

    #[test]
    #[ignore = "contacts GitHub"]
    fn real_tls_works() {
        let mut body = Vec::new();
        let readme =
            "https://raw.githubusercontent.com/Franz-89/tripwarden/initial-development/README.md";
        get(readme, &mut body, &QUICK).unwrap();
        assert!(String::from_utf8_lossy(&body).contains("Tripwarden"));
    }

    #[test]
    #[ignore = "contacts expired.badssl.com"]
    fn real_tls_refuses_an_expired_certificate() {
        let error = get("https://expired.badssl.com/", &mut Vec::new(), &QUICK).unwrap_err();
        // The certificate, not a connection that failed for another reason.
        assert!(
            matches!(error, DownloadError::Network(io::ErrorKind::InvalidData)),
            "{error:?}"
        );
    }
}
