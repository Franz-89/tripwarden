//! Permanent WMI event consumers in `root\subscription`, read through COM.

#[cfg(any(windows, test))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(windows, test))]
use std::sync::mpsc;
#[cfg(any(windows, test))]
use std::thread;
#[cfg(any(windows, test))]
use std::time::Duration;

use tripwarden_core::{AutostartEntry, AutostartKind};

#[cfg(any(windows, test))]
use crate::event_log::parse_time;

use super::quote;

/// The properties of one event consumer.
#[derive(Debug, Clone, Default)]
pub(crate) struct Consumer {
    pub class: String,
    pub name: String,
    pub template: Option<String>,
    pub executable: Option<String>,
    pub script_file: Option<String>,
    pub script_text: Option<String>,
}

/// The entry for a consumer, without its target, and the command line that names its file.
pub(crate) fn entry(consumer: &Consumer) -> (AutostartEntry, Option<String>) {
    let filled = |value: &Option<String>| value.clone().filter(|text| !text.trim().is_empty());
    let (command, program) = match consumer.class.as_str() {
        "CommandLineEventConsumer" => {
            let template = filled(&consumer.template);
            let executable = filled(&consumer.executable);
            let program = executable
                .as_deref()
                .map(quote)
                .or_else(|| template.clone());
            (template.or(executable).unwrap_or_default(), program)
        }
        "ActiveScriptEventConsumer" => {
            let file = filled(&consumer.script_file);
            let program = file.as_deref().map(quote);
            let command = file.or_else(|| filled(&consumer.script_text));
            (command.unwrap_or_default(), program)
        }
        class => (class.to_owned(), None),
    };
    let entry = AutostartEntry {
        kind: AutostartKind::WmiSubscription,
        location: format!(
            r#"root\subscription:{}.Name="{}""#,
            consumer.class, consumer.name
        ),
        name: consumer.name.clone(),
        command,
        target: None,
    };
    (entry, program)
}

/// Runs `read` on a thread of its own and waits for it up to `limit`. While an earlier call
/// on `busy` has not ended no other is started: a hung service holds one thread, not one more
/// at every call.
#[cfg(any(windows, test))]
pub(crate) fn bounded<T: Send + 'static>(
    busy: &'static AtomicBool,
    limit: Duration,
    read: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    if busy.swap(true, Ordering::AcqRel) {
        return Err("WMI is still not answering".to_owned());
    }
    // Released when the thread ends, however it does, or could not be started.
    struct Release(&'static AtomicBool);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let release = Release(busy);
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("tripwarden-wmi".to_owned())
        .spawn(move || {
            let found = read();
            drop(release);
            let _ = sender.send(found);
        })
        .map_err(|err| format!("failed to spawn the WMI thread: {err}"))?;
    receiver
        .recv_timeout(limit)
        .map_err(|_| "WMI did not answer in time".to_owned())
}

/// The Unix time in milliseconds of a WMI `datetime`: `yyyymmddHHMMSS.ffffff` and the minutes
/// from UTC with their sign.
#[cfg(any(windows, test))]
fn datetime_ms(text: &str) -> Option<i64> {
    let part = |range| text.get(range);
    let (local, offset) = (part(0..21)?, text.get(21..)?);
    let iso = format!(
        "{}-{}-{}T{}:{}:{}.{}Z",
        local.get(0..4)?,
        local.get(4..6)?,
        local.get(6..8)?,
        local.get(8..10)?,
        local.get(10..12)?,
        local.get(12..14)?,
        local.get(15..21)?,
    );
    let minutes: i64 = offset.parse().ok()?;
    Some(parse_time(&iso)?.0 - minutes.checked_mul(60_000)?)
}

#[cfg(windows)]
pub(crate) use query::consumers;
#[cfg(windows)]
pub(crate) use query::process_command_lines;

#[cfg(windows)]
mod query {
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    use super::{Consumer, bounded, datetime_ms};
    use crate::autostart::com::{Com, wmi_objects};

    /// The longest the whole query may take.
    const LIMIT: Duration = Duration::from_secs(8);

    /// Reads every consumer on a thread of its own, so that a stuck WMI service cannot hold
    /// the caller.
    pub(crate) fn consumers() -> Result<Vec<Consumer>, String> {
        static BUSY: AtomicBool = AtomicBool::new(false);
        let deadline = Instant::now() + LIMIT;
        bounded(&BUSY, LIMIT, move || read(deadline))?
    }

    /// The command line of each running process that has one, with its pid and creation time:
    /// `Win32_Process` is the documented way to ask for those of other processes.
    pub(crate) fn process_command_lines() -> Result<Vec<(u32, i64, String)>, String> {
        static BUSY: AtomicBool = AtomicBool::new(false);
        let deadline = Instant::now() + LIMIT;
        bounded(&BUSY, LIMIT, move || {
            let _com = Com::start();
            let mut found = Vec::new();
            wmi_objects(
                r"root\cimv2",
                "SELECT Handle, CreationDate, CommandLine FROM Win32_Process",
                deadline,
                |object| {
                    // `Handle` is the pid, as text.
                    let pid = object.text("Handle").and_then(|t| t.parse().ok());
                    let created = object.text("CreationDate").and_then(|t| datetime_ms(&t));
                    let line = object.text("CommandLine").filter(|t| !t.is_empty());
                    if let (Some(pid), Some(created), Some(line)) = (pid, created, line) {
                        found.push((pid, created, line));
                    }
                },
            )?;
            Ok(found)
        })?
    }

    fn read(deadline: Instant) -> Result<Vec<Consumer>, String> {
        let _com = Com::start();
        let mut consumers = Vec::new();
        wmi_objects(
            r"root\subscription",
            "SELECT * FROM __EventConsumer",
            deadline,
            |object| {
                consumers.push(Consumer {
                    class: object.text("__CLASS").unwrap_or_default(),
                    name: object.text("Name").unwrap_or_default(),
                    template: object.text("CommandLineTemplate"),
                    executable: object.text("ExecutablePath"),
                    script_file: object.text("ScriptFileName"),
                    script_text: object.text("ScriptText"),
                });
            },
        )?;
        Ok(consumers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn consumer(class: &str) -> Consumer {
        Consumer {
            class: class.to_owned(),
            name: "n".to_owned(),
            ..Consumer::default()
        }
    }

    #[test]
    fn a_command_line_consumer_runs_its_program_or_template() {
        let mut command = consumer("CommandLineEventConsumer");
        command.template = Some("a.exe -x".to_owned());
        let (entry, program) = entry(&command);
        assert_eq!(entry.kind, AutostartKind::WmiSubscription);
        assert_eq!(
            entry.location,
            r#"root\subscription:CommandLineEventConsumer.Name="n""#
        );
        assert_eq!(
            (entry.name.as_str(), entry.command.as_str()),
            ("n", "a.exe -x")
        );
        assert_eq!(program.as_deref(), Some("a.exe -x"));

        command.executable = Some(r"C:\a b\a.exe".to_owned());
        let (entry, program) = super::entry(&command);
        assert_eq!(entry.command, "a.exe -x");
        assert_eq!(program.as_deref(), Some("\"C:\\a b\\a.exe\""));
    }

    #[test]
    fn a_script_consumer_runs_its_file_or_text() {
        let mut script = consumer("ActiveScriptEventConsumer");
        script.script_text = Some("x = 1".to_owned());
        let (found, program) = entry(&script);
        assert_eq!((found.command.as_str(), program), ("x = 1", None));
        script.script_file = Some(r"C:\s.vbs".to_owned());
        let (found, program) = entry(&script);
        assert_eq!(found.command, r"C:\s.vbs");
        assert_eq!(program.as_deref(), Some("\"C:\\s.vbs\""));
    }

    #[test]
    fn a_query_that_hangs_is_the_only_one() {
        static BUSY: AtomicBool = AtomicBool::new(false);
        let (release, hang) = mpsc::channel::<()>();
        let limit = Duration::from_millis(20);
        let hung = bounded(&BUSY, limit, move || hang.recv().is_ok());
        assert!(hung.is_err());
        let started = bounded(&BUSY, limit, || panic!("a second query was started"));
        assert_eq!(
            started,
            Err::<(), _>("WMI is still not answering".to_owned())
        );
        release.send(()).expect("release the query");
        while BUSY.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(bounded(&BUSY, Duration::from_secs(5), || 7), Ok(7));
    }

    #[test]
    fn reads_the_dates_of_wmi() {
        assert_eq!(datetime_ms("19700101010001.500999+060"), Some(1_500));
        assert_eq!(datetime_ms("19691231190000.000000-300"), Some(0));
        for bad in [
            "",
            "19700101000000",
            "1970010100000x.000000+000",
            "é9700101000000.000000+000",
        ] {
            assert_eq!(datetime_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn other_consumers_have_no_file() {
        let (found, program) = entry(&consumer("NTEventLogEventConsumer"));
        assert_eq!(found.command, "NTEventLogEventConsumer");
        assert_eq!((found.target, program), (None, None));
    }
}
