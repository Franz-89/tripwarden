//! Framing and greeting, with damaged and hostile input.

use std::io::{self, Read};

use serde_json::{Value, json};
use tripwarden_protocol::{
    FrameError, MAX_HELLO_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PROTOCOL_VERSION,
    read_frame, read_hello, write_frame, write_hello,
};

fn framed(body: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    bytes.extend_from_slice(body);
    bytes
}

fn read_value(mut bytes: &[u8]) -> Result<Option<Value>, FrameError> {
    read_frame(&mut bytes, MAX_REQUEST_BYTES)
}

/// Hands out at most `step` bytes a time and remembers the largest buffer it was offered.
struct Trickle<'a> {
    bytes: &'a [u8],
    step: usize,
    largest_offer: usize,
    interrupt: bool,
}

impl<'a> Trickle<'a> {
    fn new(bytes: &'a [u8], step: usize) -> Self {
        Self {
            bytes,
            step,
            largest_offer: 0,
            interrupt: false,
        }
    }
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.largest_offer = self.largest_offer.max(buf.len());
        let n = buf.len().min(self.step).min(self.bytes.len());
        buf[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes = &self.bytes[n..];
        Ok(n)
    }
}

#[test]
fn a_written_message_is_its_length_then_its_json() {
    let mut sent = Vec::new();
    write_frame(&mut sent, &json!({"a": 1}), MAX_REQUEST_BYTES).unwrap();
    assert_eq!(sent, framed(br#"{"a":1}"#));
}

#[test]
fn messages_are_read_back_one_by_one_until_a_clean_end() {
    let mut sent = Vec::new();
    write_frame(&mut sent, &json!(1), MAX_REQUEST_BYTES).unwrap();
    write_frame(&mut sent, &json!("two"), MAX_REQUEST_BYTES).unwrap();
    for step in [1, 3, 4096] {
        let mut reader = Trickle::new(&sent, step);
        let first: Option<Value> = read_frame(&mut reader, MAX_REQUEST_BYTES).unwrap();
        let second: Option<Value> = read_frame(&mut reader, MAX_REQUEST_BYTES).unwrap();
        let end: Option<Value> = read_frame(&mut reader, MAX_REQUEST_BYTES).unwrap();
        assert_eq!(
            (first, second, end),
            (Some(json!(1)), Some(json!("two")), None)
        );
    }
}

#[test]
fn closing_in_the_middle_of_a_message_is_reported_at_every_byte() {
    let message = framed(br#"{"a":1}"#);
    for cut in 1..message.len() {
        let got = read_value(&message[..cut]);
        assert!(
            matches!(got, Err(FrameError::Truncated)),
            "cut at {cut}: {got:?}"
        );
    }
}

#[test]
fn an_announced_length_of_zero_is_refused() {
    assert!(matches!(read_value(&[0; 4]), Err(FrameError::Empty)));
}

#[test]
fn a_length_over_the_limit_is_refused_before_reading_on() {
    for length in [u32::try_from(MAX_REQUEST_BYTES).unwrap() + 1, u32::MAX] {
        let mut bytes = length.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"rest");
        let mut reader = bytes.as_slice();
        let got = read_frame::<Value>(&mut reader, MAX_REQUEST_BYTES);
        assert!(matches!(got, Err(FrameError::TooLarge)), "{got:?}");
        assert_eq!(reader, b"rest");
    }
}

#[test]
fn memory_follows_the_bytes_that_arrive_not_the_announced_length() {
    let mut bytes = u32::try_from(MAX_RESPONSE_BYTES)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    bytes.push(b'[');
    let mut reader = Trickle::new(&bytes, 4096);
    let got = read_frame::<Value>(&mut reader, MAX_RESPONSE_BYTES);
    assert!(matches!(got, Err(FrameError::Truncated)), "{got:?}");
    assert!(reader.largest_offer <= 8 * 1024, "{}", reader.largest_offer);
}

#[test]
fn invalid_or_deeply_nested_json_is_an_error() {
    let deep = vec![b'['; MAX_REQUEST_BYTES];
    for body in [
        &b"{"[..],
        b"1 2",
        b"{}x",
        b" ",
        &[0xff, 0xfe],
        deep.as_slice(),
    ] {
        let got = read_value(&framed(body));
        assert!(matches!(got, Err(FrameError::Invalid)), "{got:?}");
    }
}

#[test]
fn a_message_over_the_limit_sends_nothing() {
    let mut sent = Vec::new();
    let text = "x".repeat(MAX_REQUEST_BYTES);
    let got = write_frame(&mut sent, &text, MAX_REQUEST_BYTES);
    assert!(matches!(got, Err(FrameError::TooLarge)), "{got:?}");
    assert!(sent.is_empty());

    // Exactly at the limit (two bytes are the quotes) is accepted on both sides.
    let text = "x".repeat(MAX_REQUEST_BYTES - 2);
    write_frame(&mut sent, &text, MAX_REQUEST_BYTES).unwrap();
    let got: Option<String> = read_frame(&mut sent.as_slice(), MAX_REQUEST_BYTES).unwrap();
    assert_eq!(got, Some(text));
}

#[test]
fn a_reading_failure_keeps_its_cause() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    let got = read_frame::<Value>(&mut Broken, MAX_REQUEST_BYTES);
    assert!(
        matches!(&got, Err(FrameError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied),
        "{got:?}"
    );
}

#[test]
fn the_greeting_has_a_fixed_form() {
    let mut sent = Vec::new();
    write_hello(&mut sent).unwrap();
    assert_eq!(sent, framed(br#"{"version":13}"#));
    read_hello(&mut sent.as_slice()).unwrap();
}

#[test]
fn another_version_is_reported_with_both_numbers() {
    // A newer program may say more in its greeting: its version must still be readable.
    let theirs = PROTOCOL_VERSION + 1;
    let hello = framed(format!(r#"{{"version":{theirs},"new":[true]}}"#).as_bytes());
    let got = read_hello(&mut hello.as_slice());
    assert!(
        matches!(got, Err(FrameError::Version { ours: PROTOCOL_VERSION, theirs: t }) if t == theirs),
        "{got:?}"
    );
}

#[test]
fn damaged_greetings_are_refused() {
    for body in [
        &br#"{}"#[..],
        br#"{"version":-1}"#,
        br#"{"version":"1"}"#,
        br#"{"version":4294967296}"#,
        br#"{"version":1,"version":2}"#,
    ] {
        let got = read_hello(&mut framed(body).as_slice());
        assert!(matches!(got, Err(FrameError::Invalid)), "{got:?}");
    }
    let long = framed(&vec![b' '; MAX_HELLO_BYTES + 1]);
    assert!(matches!(
        read_hello(&mut long.as_slice()),
        Err(FrameError::TooLarge)
    ));
    assert!(matches!(
        read_hello(&mut [].as_slice()),
        Err(FrameError::Closed)
    ));
}
