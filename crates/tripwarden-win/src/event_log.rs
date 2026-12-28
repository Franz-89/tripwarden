//! Records of the Windows event logs: parsing their XML, and following a channel.
//! Logs are only ever read.

use std::fmt;

use quick_xml::Reader;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use tripwarden_core::Timestamp;

/// Largest record parsed. A PowerShell script block part, the largest one, is far smaller.
const MAX_XML_BYTES: usize = 1024 * 1024;
/// Most data fields a record may have.
const MAX_FIELDS: usize = 1024;
/// Deepest element nesting accepted.
const MAX_DEPTH: usize = 32;

/// One record of an event log.
#[derive(Clone, PartialEq, Eq)]
pub struct LogRecord {
    pub id: u32,
    /// Position in its channel.
    pub record: u64,
    pub at: Timestamp,
    /// The process that wrote the record, `0` when not told.
    pub pid: u32,
    /// The data, in the order of the record; the name is empty when the record has none.
    pub fields: Vec<(String, String)>,
}

/// Shows the field names only: a value can be a script or a command line.
impl fmt::Debug for LogRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.fields.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("LogRecord")
            .field("id", &self.id)
            .field("record", &self.record)
            .field("at", &self.at)
            .field("pid", &self.pid)
            .field("fields", &names)
            .finish()
    }
}

impl LogRecord {
    /// The value of the first field called `name`.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Why a log, or another part of the system, could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogReadError {
    MissingChannel,
    AccessDenied,
    /// The reading thread ended before it was asked to.
    Stopped,
    /// Any other Win32 error code.
    Os(u32),
}

impl fmt::Display for LogReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingChannel => f.write_str("the event log channel does not exist"),
            Self::AccessDenied => f.write_str("access denied"),
            Self::Stopped => f.write_str("the log reader stopped"),
            Self::Os(code) => write!(f, "Win32 error {code}"),
        }
    }
}

impl std::error::Error for LogReadError {}

/// What a subscription noticed besides the records it delivered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogStatus {
    /// Times the log was found cleared; reading went on from its first record.
    pub cleared: u64,
    /// Times records were overwritten before they could be read.
    pub rotated: u64,
    /// Records that could not be rendered or parsed.
    pub unreadable: u64,
    /// Why nothing is being read right now.
    pub error: Option<LogReadError>,
}

/// An element that is still open.
struct Open {
    name: String,
    /// The `Name` attribute of a `Data` element.
    data_name: String,
    text: String,
    has_child: bool,
}

#[derive(Default)]
struct Parsed {
    id: Option<u32>,
    record: Option<u64>,
    at: Option<Timestamp>,
    pid: u32,
    fields: Vec<(String, String)>,
}

/// The record in `xml`, as `EvtRender` writes it; `None` when it is not a whole, sensible record.
pub fn parse_record(xml: &str) -> Option<LogRecord> {
    if xml.len() > MAX_XML_BYTES {
        return None;
    }
    let mut reader = Reader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut open: Vec<Open> = Vec::new();
    let mut parsed = Parsed::default();
    let mut closed = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(tag) => {
                let name = tag.local_name().as_ref().to_owned();
                if open.len() >= MAX_DEPTH || (open.is_empty() && (closed || name != "Event")) {
                    return None;
                }
                let data_name = parsed.start(&open, &name, &tag)?;
                if let Some(parent) = open.last_mut() {
                    parent.has_child = true;
                }
                open.push(Open {
                    name,
                    data_name,
                    text: String::new(),
                    has_child: false,
                });
            }
            Event::End(_) => {
                let element = open.pop()?;
                parsed.end(&open, element)?;
                closed |= open.is_empty();
            }
            Event::Text(text) => open.last_mut().into_iter().for_each(|e| e.text += &text),
            Event::CData(text) => open.last_mut().into_iter().for_each(|e| e.text += &text),
            Event::GeneralRef(reference) => {
                let character = match reference.resolve_char_ref() {
                    Ok(Some(character)) => character.to_string(),
                    Ok(None) => resolve_predefined_entity(&reference)?.to_owned(),
                    // Windows writes references to characters XML does not allow.
                    Err(_) => char::REPLACEMENT_CHARACTER.to_string(),
                };
                open.last_mut()?.text += &character;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !closed || !open.is_empty() {
        return None;
    }
    Some(LogRecord {
        id: parsed.id?,
        record: parsed.record?,
        at: parsed.at?,
        pid: parsed.pid,
        fields: parsed.fields,
    })
}

impl Parsed {
    /// Reads the attributes that matter; returns the name of a data element.
    fn start(&mut self, open: &[Open], name: &str, tag: &BytesStart<'_>) -> Option<String> {
        let attribute = |key: &str| match tag.try_get_attribute(key) {
            Ok(found) => Some(found.map(|a| a.value.into_owned())),
            Err(_) => None,
        };
        match (open.get(1).map(|e| e.name.as_str()), open.len(), name) {
            (Some("System"), 2, "TimeCreated") => {
                self.at = Some(parse_time(&attribute("SystemTime")??)?);
            }
            (Some("System"), 2, "Execution") => {
                if let Some(pid) = attribute("ProcessID")? {
                    self.pid = pid.parse().ok()?;
                }
            }
            (Some("EventData"), 2, "Data") => {
                // Attribute values keep their references: field names have none in practice.
                return Some(attribute("Name")?.unwrap_or_default());
            }
            _ => {}
        }
        Some(String::new())
    }

    /// Takes the text of an element that just closed; `open` holds its ancestors.
    fn end(&mut self, open: &[Open], element: Open) -> Option<()> {
        let Some(section) = open.get(1).map(|e| e.name.as_str()) else {
            return Some(());
        };
        match (section, open.len(), element.name.as_str()) {
            ("System", 2, "EventID") => self.id = Some(element.text.trim().parse().ok()?),
            ("System", 2, "EventRecordID") => {
                self.record = Some(element.text.trim().parse().ok()?);
            }
            ("EventData", 2, "Data") => self.field(element.data_name, element.text)?,
            // The leaves below the single element that wraps user data.
            ("UserData", 3.., _) if !element.has_child => {
                self.field(element.name, element.text)?;
            }
            _ => {}
        }
        Some(())
    }

    fn field(&mut self, name: String, value: String) -> Option<()> {
        if self.fields.len() >= MAX_FIELDS {
            return None;
        }
        self.fields.push((name, value));
        Some(())
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, with up to nine decimals.
pub(crate) fn parse_time(text: &str) -> Option<Timestamp> {
    let text = text.strip_suffix('Z')?;
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) if (1..=9).contains(&fraction.len()) => (whole, fraction),
        Some(_) => return None,
        None => (text, ""),
    };
    let bytes = whole.as_bytes();
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if bytes.len() != 19 || separators.iter().any(|&(at, c)| bytes[at] != c) {
        return None;
    }
    let digits = |text: &[u8]| {
        text.iter().try_fold(0i64, |value, &c| {
            c.is_ascii_digit().then(|| value * 10 + i64::from(c - b'0'))
        })
    };
    let part = |from: usize, to: usize| digits(&bytes[from..to]);
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    let (hour, minute, second) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + i64::from(leap),
        _ => return None,
    };
    if day < 1 || day > days_in_month || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days since 1970-01-01, counting years from March so that the leap day is the last one.
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let mut millis = digits(&fraction.as_bytes()[..fraction.len().min(3)])?;
    for _ in fraction.len()..3 {
        millis *= 10;
    }
    digits(fraction.as_bytes())?;
    Some(Timestamp(
        (((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millis,
    ))
}

/// How far a channel has been read, to skip what was delivered and to notice what was lost.
#[cfg(any(windows, test))]
#[derive(Debug)]
struct Cursor {
    /// Highest record consumed.
    position: u64,
    /// Records up to here were consumed by an earlier subscription.
    floor: u64,
    /// The latest time of a consumed record, or of the start; and what it was at the floor.
    latest: Timestamp,
    floor_time: Timestamp,
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum Take {
    New,
    /// New, and numbered below what was read before: the log started again.
    Restarted,
    Seen,
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum Gap {
    Cleared,
    Rotated,
}

/// What Windows says of a log, one number at a time.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Measured {
    Oldest,
    Count,
}

/// Times a log is measured again when it changes meanwhile.
#[cfg(any(windows, test))]
const MEASURES: usize = 20;
/// `ERROR_RETRY`.
#[cfg(any(windows, test))]
const KEEPS_CHANGING: u32 = 1237;

/// The oldest and newest record of a log, `None` when it is empty.
///
/// A full log drops its oldest records, thousands of them at times, while it is measured. A count
/// from before with an oldest record from after would give a newest one that does not exist yet,
/// and the log would later seem cleared: both are asked for until neither has changed.
#[cfg(any(windows, test))]
fn measure(mut ask: impl FnMut(Measured) -> Result<u64, u32>) -> Result<Option<(u64, u64)>, u32> {
    for _ in 0..MEASURES {
        let count = ask(Measured::Count)?;
        if count == 0 {
            return Ok(None);
        }
        let oldest = ask(Measured::Oldest)?;
        if ask(Measured::Count)? == count && ask(Measured::Oldest)? == oldest {
            return Ok(Some((oldest, oldest.saturating_add(count - 1))));
        }
    }
    Err(KEEPS_CHANGING)
}

#[cfg(any(windows, test))]
impl Cursor {
    /// A cursor after record `position`, started at time `at`.
    fn new(position: u64, at: Timestamp) -> Self {
        Self {
            position,
            floor: 0,
            latest: at,
            floor_time: at,
        }
    }

    fn take(&mut self, record: u64, at: Timestamp) -> Take {
        // A later record with an old number is of a log that started again after a clear.
        if record <= self.floor && at <= self.floor_time {
            return Take::Seen;
        }
        let restarted = record <= self.position;
        self.latest = self.latest.max(at);
        if restarted {
            self.floor = 0;
        }
        self.position = record;
        if restarted {
            Take::Restarted
        } else {
            Take::New
        }
    }

    /// Compares what was read with the oldest and newest record of the log, `None` when it is
    /// empty. Only meaningful once everything had been read.
    fn check(&self, range: Option<(u64, u64)>) -> Option<Gap> {
        if self.position == 0 {
            return None;
        }
        match range {
            None => Some(Gap::Cleared),
            Some((_, newest)) if newest < self.position => Some(Gap::Cleared),
            Some((oldest, _)) if oldest > self.position.saturating_add(1) => Some(Gap::Rotated),
            Some(_) => None,
        }
    }

    /// Everything up to `newest` has been looked at.
    fn caught_up(&mut self, newest: u64) {
        self.position = self.position.max(newest);
    }

    /// The log is about to be read again from its first record, after `gap`.
    fn restart(&mut self, gap: Option<&Gap>) {
        if gap == Some(&Gap::Cleared) {
            self.position = 0;
        }
        self.floor = self.position;
        self.floor_time = self.latest;
    }
}

#[cfg(windows)]
pub use live::LogSubscription;
#[cfg(windows)]
pub(crate) use live::Signal;

#[cfg(windows)]
mod live {
    use std::ptr;
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    use tripwarden_core::Timestamp;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND,
        ERROR_EVT_QUERY_RESULT_STALE, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_OPERATION,
        ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError, HANDLE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::EventLog::{
        EVT_HANDLE, EVT_VARIANT, EvtClose, EvtGetLogInfo, EvtLogNumberOfLogRecords,
        EvtLogOldestRecordNumber, EvtNext, EvtOpenChannelPath, EvtOpenLog, EvtRender,
        EvtRenderEventXml, EvtSubscribe, EvtSubscribeStartAtOldestRecord,
        EvtSubscribeToFutureEvents,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };

    use super::{
        Cursor, Gap, LogReadError, LogRecord, LogStatus, MAX_XML_BYTES, Measured, Take, measure,
        parse_record,
    };
    use crate::autostart::registry::wide;
    use crate::collector::now_timestamp;

    /// How often the log is looked at when nothing is signalled, to notice a cleared one.
    const POLL_MS: u32 = 5_000;
    /// How long one `EvtNext` may wait.
    const NEXT_MS: u32 = 100;
    const BATCH: usize = 16;

    fn last_error() -> u32 {
        // SAFETY: reads the error of the last call on this thread.
        unsafe { GetLastError() }
    }

    fn error(code: u32) -> LogReadError {
        match code {
            ERROR_EVT_CHANNEL_NOT_FOUND => LogReadError::MissingChannel,
            ERROR_ACCESS_DENIED => LogReadError::AccessDenied,
            code => LogReadError::Os(code),
        }
    }

    /// An event log handle, closed on drop.
    struct Evt(EVT_HANDLE);

    impl Evt {
        fn take(handle: EVT_HANDLE) -> Result<Self, u32> {
            if handle == 0 {
                Err(last_error())
            } else {
                Ok(Self(handle))
            }
        }
    }

    impl Drop for Evt {
        fn drop(&mut self) {
            // SAFETY: the handle is valid and closed only here.
            unsafe { EvtClose(self.0) };
        }
    }

    /// A manual reset event object.
    pub(crate) struct Signal(pub(crate) HANDLE);

    // SAFETY: event handles may be used and closed from any thread.
    unsafe impl Send for Signal {}
    // SAFETY: the calls made on a shared event are thread safe.
    unsafe impl Sync for Signal {}

    impl Signal {
        pub(crate) fn new(set: bool) -> Result<Self, LogReadError> {
            // SAFETY: an unnamed event with default security.
            let handle = unsafe { CreateEventW(ptr::null(), 1, i32::from(set), ptr::null()) };
            if handle.is_null() {
                Err(error(last_error()))
            } else {
                Ok(Self(handle))
            }
        }

        pub(crate) fn set(&self) {
            // SAFETY: the handle is open.
            unsafe { SetEvent(self.0) };
        }

        fn reset(&self) {
            // SAFETY: the handle is open.
            unsafe { ResetEvent(self.0) };
        }

        pub(crate) fn is_set(&self) -> bool {
            // SAFETY: the handle is open; no waiting.
            unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for Signal {
        fn drop(&mut self) {
            // SAFETY: the handle is open and closed only here.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// The oldest and newest record of the channel, `None` when it is empty.
    fn range(channel: &[u16]) -> Result<Option<(u64, u64)>, u32> {
        // SAFETY: `channel` is NUL-terminated; a null session is this computer.
        let log = Evt::take(unsafe { EvtOpenLog(0, channel.as_ptr(), EvtOpenChannelPath) })?;
        measure(|what| {
            let property = match what {
                Measured::Oldest => EvtLogOldestRecordNumber,
                Measured::Count => EvtLogNumberOfLogRecords,
            };
            let mut value = EVT_VARIANT::default();
            let mut used = 0;
            // SAFETY: `value` has the size passed; both properties are plain numbers.
            unsafe {
                let size = size_of::<EVT_VARIANT>() as u32;
                if EvtGetLogInfo(log.0, property, size, &mut value, &mut used) == 0 {
                    return Err(last_error());
                }
                Ok(value.Anonymous.UInt64Val)
            }
        })
    }

    /// A pull subscription: `signal` is set when there is something to read.
    fn subscribe(signal: &Signal, channel: &[u16], query: &[u16], flags: u32) -> Result<Evt, u32> {
        // SAFETY: the strings are NUL-terminated, the event outlives the subscription, and there
        // is no callback, so no context either.
        Evt::take(unsafe {
            EvtSubscribe(
                0,
                signal.0,
                channel.as_ptr(),
                query.as_ptr(),
                0,
                ptr::null(),
                None,
                flags,
            )
        })
    }

    /// The XML of `event`; `buffer` is reused between calls.
    fn render(event: &Evt, buffer: &mut Vec<u16>) -> Option<String> {
        loop {
            let size = (buffer.len() * 2) as u32;
            let (mut used, mut count) = (0, 0);
            // SAFETY: `buffer` holds `size` bytes; no render context is needed for XML.
            let done = unsafe {
                EvtRender(
                    0,
                    event.0,
                    EvtRenderEventXml,
                    size,
                    buffer.as_mut_ptr().cast(),
                    &mut used,
                    &mut count,
                )
            };
            if done != 0 {
                let units = &buffer[..(used as usize / 2).min(buffer.len())];
                let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
                return Some(String::from_utf16_lossy(&units[..end]));
            }
            let needed = used as usize;
            if last_error() != ERROR_INSUFFICIENT_BUFFER
                || needed <= size as usize
                || needed > 2 * MAX_XML_BYTES
            {
                return None;
            }
            buffer.resize(needed.div_ceil(2), 0);
        }
    }

    enum Drained {
        All { restarted: bool },
        Stop,
        Failed(u32),
    }

    struct Worker<F> {
        channel: Vec<u16>,
        query: Vec<u16>,
        since: Option<Timestamp>,
        /// When the subscription began.
        started: Timestamp,
        on_record: F,
        cursor: Cursor,
        /// Whether everything in the log had been read at the last look.
        caught_up: bool,
        subscription: Option<Evt>,
        signal: Signal,
        stop: Arc<Signal>,
        status: Arc<Mutex<LogStatus>>,
        buffer: Vec<u16>,
    }

    impl<F: FnMut(LogRecord)> Worker<F> {
        fn run(mut self) {
            let handles = [self.stop.0, self.signal.0];
            loop {
                // SAFETY: both handles stay open while `self` lives.
                let woken = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, POLL_MS) };
                // A failed wait would spin: it ends the thread, which `status` reports.
                if woken == WAIT_OBJECT_0 || woken == u32::MAX {
                    return;
                }
                if !self.step() {
                    return;
                }
            }
        }

        /// Reads what there is; `false` when asked to stop.
        fn step(&mut self) -> bool {
            let range = range(&self.channel);
            if self.subscription.is_none() {
                // The log may have been cleared while nothing was reading it.
                let cleared = range.is_ok_and(|r| self.cursor.check(r) == Some(Gap::Cleared));
                self.restart(cleared.then_some(Gap::Cleared));
                return true;
            }
            if self.caught_up
                && let Ok(range) = range
                && let Some(gap) = self.cursor.check(range)
            {
                self.restart(Some(gap));
                return true;
            }
            self.signal.reset();
            match self.drain() {
                Drained::Stop => return false,
                Drained::All { restarted } => {
                    // After a restart the range read before it says nothing.
                    if !restarted && let Ok(range) = range {
                        if let Some((_, newest)) = range {
                            self.cursor.caught_up(newest);
                        }
                        self.caught_up = true;
                    }
                }
                Drained::Failed(code) => {
                    let cleared = range.is_ok_and(|r| self.cursor.check(r) == Some(Gap::Cleared));
                    let gap = if cleared {
                        Some(Gap::Cleared)
                    } else {
                        (code == ERROR_EVT_QUERY_RESULT_STALE).then_some(Gap::Rotated)
                    };
                    self.subscription = None;
                    self.note(|status| status.error = Some(error(code)));
                    match gap {
                        Some(gap) => self.restart(Some(gap)),
                        // Try again at the next look rather than at once.
                        None => self.signal.reset(),
                    }
                }
            }
            true
        }

        /// Reads the log again from its first record, skipping what was already consumed.
        fn restart(&mut self, gap: Option<Gap>) {
            match gap {
                Some(Gap::Cleared) => self.note(|status| status.cleared += 1),
                Some(Gap::Rotated) => self.note(|status| status.rotated += 1),
                None => {}
            }
            self.cursor.restart(gap.as_ref());
            // Reading from the oldest record must not deliver what came before the start.
            self.since.get_or_insert(self.started);
            self.caught_up = false;
            self.subscription = None;
            let flags = EvtSubscribeStartAtOldestRecord;
            match subscribe(&self.signal, &self.channel, &self.query, flags) {
                Ok(subscription) => {
                    self.subscription = Some(subscription);
                    self.note(|status| status.error = None);
                    self.signal.set();
                }
                Err(code) => {
                    self.note(|status| status.error = Some(error(code)));
                    self.signal.reset();
                }
            }
        }

        fn note(&self, change: impl FnOnce(&mut LogStatus)) {
            if let Ok(mut status) = self.status.lock() {
                change(&mut status);
            }
        }

        fn drain(&mut self) -> Drained {
            let mut restarted = false;
            loop {
                let Some(subscription) = &self.subscription else {
                    return Drained::All { restarted };
                };
                let mut handles = [0; BATCH];
                let mut returned = 0;
                // SAFETY: `handles` has room for the `BATCH` handles asked for.
                let done = unsafe {
                    EvtNext(
                        subscription.0,
                        BATCH as u32,
                        handles.as_mut_ptr(),
                        NEXT_MS,
                        0,
                        &mut returned,
                    )
                };
                if done == 0 {
                    return match last_error() {
                        ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT | ERROR_INVALID_OPERATION => {
                            Drained::All { restarted }
                        }
                        code => Drained::Failed(code),
                    };
                }
                // All owned at once, so that every one is closed however this ends.
                let events: Vec<Evt> = handles
                    .iter()
                    .take(returned as usize)
                    .map(|&handle| Evt(handle))
                    .collect();
                for event in &events {
                    if self.stop.is_set() {
                        return Drained::Stop;
                    }
                    let record = render(event, &mut self.buffer).and_then(|xml| parse_record(&xml));
                    let Some(record) = record else {
                        self.note(|status| status.unreadable += 1);
                        continue;
                    };
                    match self.cursor.take(record.record, record.at) {
                        Take::Seen => continue,
                        Take::Restarted => {
                            restarted = true;
                            self.caught_up = false;
                            self.note(|status| status.cleared += 1);
                        }
                        Take::New => {}
                    }
                    if self.since.is_none_or(|since| record.at >= since) {
                        (self.on_record)(record);
                    }
                }
            }
        }
    }

    /// The query for the records with one of `ids`.
    fn query(ids: &[u32]) -> String {
        let ids: Vec<String> = ids.iter().map(|id| format!("EventID={id}")).collect();
        format!("*[System[({})]]", ids.join(" or "))
    }

    /// A channel being followed. Records arrive on a thread of its own; dropping this waits for
    /// that thread, so the callback is never running afterwards.
    pub struct LogSubscription {
        stop: Arc<Signal>,
        status: Arc<Mutex<LogStatus>>,
        worker: Option<JoinHandle<()>>,
    }

    impl LogSubscription {
        /// Delivers the records of `channel` with one of `ids`: with `since`, first those
        /// already logged from that time on, then the new ones, each once and in order.
        /// `on_record` should only hand the record over: while it runs nothing else is read.
        pub fn start(
            channel: &str,
            ids: &[u32],
            since: Option<Timestamp>,
            on_record: impl FnMut(LogRecord) + Send + 'static,
        ) -> Result<Self, LogReadError> {
            if ids.is_empty() {
                return Err(LogReadError::Os(ERROR_INVALID_PARAMETER));
            }
            let (channel, query) = (wide(channel), wide(&query(ids)));
            // Nothing is asked about the log before this: a record that arrived in between
            // would not be delivered. The first look finds how far the log goes.
            let flags = match since {
                Some(_) => EvtSubscribeStartAtOldestRecord,
                None => EvtSubscribeToFutureEvents,
            };
            let started = now_timestamp();
            // Set from the start, so the first look happens at once.
            let signal = Signal::new(true)?;
            let subscription = subscribe(&signal, &channel, &query, flags).map_err(error)?;
            let stop = Arc::new(Signal::new(false)?);
            let status = Arc::new(Mutex::new(LogStatus::default()));
            let worker = Worker {
                channel,
                query,
                since,
                on_record,
                cursor: Cursor::new(0, started),
                started,
                caught_up: false,
                subscription: Some(subscription),
                signal,
                stop: Arc::clone(&stop),
                status: Arc::clone(&status),
                buffer: vec![0; 8 * 1024],
            };
            let worker = thread::Builder::new()
                .name("tripwarden-log".to_owned())
                .spawn(move || worker.run())
                .map_err(|err| {
                    LogReadError::Os(err.raw_os_error().unwrap_or_default().unsigned_abs())
                })?;
            Ok(Self {
                stop,
                status,
                worker: Some(worker),
            })
        }

        /// What was noticed so far; the counters only grow.
        pub fn status(&self) -> LogStatus {
            let mut status = self.status.lock().map(|s| *s).unwrap_or_default();
            if self.worker.as_ref().is_none_or(JoinHandle::is_finished) {
                status.error = Some(LogReadError::Stopped);
            }
            status
        }
    }

    impl Drop for LogSubscription {
        fn drop(&mut self) {
            self.stop.set();
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_query_names_only_the_ids() {
            assert_eq!(query(&[4104]), "*[System[(EventID=4104)]]");
            assert_eq!(
                query(&[1116, 1117]),
                "*[System[(EventID=1116 or EventID=1117)]]"
            );
        }

        /// The PowerShell log is full on most PCs: starting `powershell` often enough while this
        /// runs makes Windows drop the oldest records.
        #[test]
        #[ignore = "needs a full PowerShell log that is being written to"]
        fn the_range_stays_right_while_the_oldest_records_are_dropped() {
            let channel = wide("Microsoft-Windows-PowerShell/Operational");
            let end = std::time::Instant::now() + std::time::Duration::from_secs(45);
            let (mut looks, mut drops, mut wrong) = (0, 0, Vec::new());
            let mut before = range(&channel).unwrap().unwrap();
            while std::time::Instant::now() < end {
                let now = range(&channel).unwrap().unwrap();
                looks += 1;
                drops += usize::from(now.0 > before.0);
                if now.1 < before.1 || now.0 < before.0 {
                    wrong.push((before, now));
                }
                before = now;
            }
            println!(
                "{looks} looks, {drops} drops, {} wrong: {wrong:?}",
                wrong.len()
            );
            assert!(drops > 0, "nothing was dropped meanwhile");
            assert!(wrong.is_empty());
        }

        #[test]
        #[ignore = "needs administrator rights"]
        fn record_numbers_stay_within_the_range_of_the_log() {
            for channel in [
                "System",
                "Microsoft-Windows-Windows Defender/Operational",
                "Microsoft-Windows-PowerShell/Operational",
            ] {
                let ids = [1000, 1116, 4104, 7040];
                let subscription =
                    LogSubscription::start(channel, &ids, Some(Timestamp(0)), |_| {})
                        .expect(channel);
                // Long enough for the replay and two looks at the log.
                thread::sleep(std::time::Duration::from_secs(12));
                let status = subscription.status();
                assert_eq!(
                    (status.cleared, status.rotated, status.error),
                    (0, 0, None),
                    "{channel}"
                );
                println!("unreadable records: {}", status.unreadable);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_taken_once_and_a_restarted_log_is_noticed() {
        let mut cursor = Cursor::new(10, Timestamp(0));
        assert_eq!(cursor.take(11, Timestamp(11)), Take::New);
        assert_eq!(cursor.take(15, Timestamp(15)), Take::New);
        assert_eq!(cursor.take(2, Timestamp(2)), Take::Restarted);
        assert_eq!(cursor.take(3, Timestamp(3)), Take::New);
    }

    #[test]
    fn a_log_read_again_skips_what_was_consumed() {
        let mut cursor = Cursor::new(0, Timestamp(0));
        cursor.take(7, Timestamp(7));
        cursor.restart(Some(&Gap::Rotated));
        assert_eq!(cursor.take(6, Timestamp(6)), Take::Seen);
        assert_eq!(cursor.take(7, Timestamp(7)), Take::Seen);
        assert_eq!(cursor.take(9, Timestamp(9)), Take::New);
        // After a clear every record is new.
        cursor.restart(Some(&Gap::Cleared));
        assert_eq!(cursor.take(1, Timestamp(1)), Take::New);
    }

    #[test]
    fn a_new_generation_is_not_hidden_by_the_floor_of_the_old_one() {
        let mut cursor = Cursor::new(0, Timestamp(0));
        cursor.take(5, Timestamp(10));
        cursor.take(7, Timestamp(20));
        // Cleared and already longer than before when it is noticed: nobody saw the clear.
        cursor.restart(None);
        assert_eq!(cursor.take(1, Timestamp(100)), Take::Restarted);
        assert_eq!(cursor.take(2, Timestamp(101)), Take::New);
    }

    #[test]
    fn a_log_that_drops_records_while_it_is_measured_is_measured_again() {
        // 100 records from 1, of which 40 are dropped after `at` questions.
        for at in 0..8 {
            let mut asked = 0;
            let range = measure(|what| {
                asked += 1;
                let (oldest, count) = if asked > at { (41, 60) } else { (1, 100) };
                Ok(match what {
                    Measured::Oldest => oldest,
                    Measured::Count => count,
                })
            });
            let (oldest, newest) = range.unwrap().unwrap();
            assert_eq!(newest, 100, "dropped after {at}");
            assert!([1, 41].contains(&oldest));
        }
        assert_eq!(measure(|_| Ok(0)), Ok(None));
        assert_eq!(measure(|_| Err(5)), Err(5));
        let mut number = 0;
        let changing = measure(|_| {
            number += 1;
            Ok(number)
        });
        assert_eq!(changing, Err(KEEPS_CHANGING));
    }

    #[test]
    fn a_cleared_or_rotated_log_is_told_apart() {
        let mut cursor = Cursor::new(0, Timestamp(0));
        assert_eq!(cursor.check(None), None);
        assert_eq!(cursor.check(Some((500, 600))), None);
        cursor.caught_up(20);
        cursor.caught_up(5);
        assert_eq!(cursor.check(Some((1, 20))), None);
        assert_eq!(cursor.check(Some((21, 30))), None);
        assert_eq!(cursor.check(Some((22, 30))), Some(Gap::Rotated));
        assert_eq!(cursor.check(Some((1, 3))), Some(Gap::Cleared));
        assert_eq!(cursor.check(None), Some(Gap::Cleared));
    }
}
