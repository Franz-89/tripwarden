use std::process::ExitCode;

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("tripwarden only runs on Windows.");
    ExitCode::from(1)
}

#[cfg(windows)]
fn main() -> ExitCode {
    win_cli::run()
}

#[cfg(windows)]
mod win_cli {
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, BufWriter, Write};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc::{self, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use tripwarden_core::{
        Event, EventKind, FileFacts, Timestamp, WinPath, write_event, write_header,
    };
    use tripwarden_win::{
        ProcessTable, ProcessTrace, RawEvent, file_facts, snapshot_processes, to_file_facts,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetProcessTimes, OpenProcessToken, SetThreadPriority,
        THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
    };

    const WRITER_CHANNEL_CAPACITY: usize = 4096;
    const FACTS_CHANNEL_CAPACITY: usize = 4096;
    /// Most files remembered as already examined; beyond it the memory starts over.
    const FACTS_CACHE_CAPACITY: usize = 4096;
    const SESSION_NAME: &str = "TripwardenRecord";
    const USAGE: &str = "usage: tripwarden record --out <file> [--seconds <n>] \
        [--until-stdin-closes] [--facts]\n--seconds is required without --until-stdin-closes";

    #[derive(Debug, PartialEq, Eq)]
    enum Command {
        Help,
        Record(RecordArgs),
    }

    #[derive(Debug, PartialEq, Eq)]
    struct RecordArgs {
        /// `None` only together with `until_stdin_closes`.
        seconds: Option<u64>,
        until_stdin_closes: bool,
        out: PathBuf,
        facts: bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct FileStamp {
        size: u64,
        modified: Option<SystemTime>,
    }

    /// A path decoded by the collector; a replacement character means the real name is different.
    fn event_path(text: String) -> WinPath {
        WinPath {
            lossy: text.contains(char::REPLACEMENT_CHARACTER),
            text,
        }
    }

    fn now_timestamp() -> Timestamp {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        Timestamp(ms)
    }

    /// How many start events lacked a field, so the gaps can be reported.
    #[derive(Default)]
    struct StartedCounts {
        total: AtomicU64,
        without_image: AtomicU64,
        without_command_line: AtomicU64,
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an open Win32 handle owned exclusively by this guard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(crate) fn run() -> ExitCode {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        match parse_args(&args) {
            Ok(Command::Help) => {
                println!("{USAGE}");
                ExitCode::SUCCESS
            }
            Ok(Command::Record(record_args)) => run_record(&record_args),
            Err(msg) => {
                eprintln!("error: {msg}");
                eprintln!("{USAGE}");
                ExitCode::from(1)
            }
        }
    }

    /// Returns the value of an `--option=value` argument, without requiring valid Unicode.
    fn strip_option(arg: &OsStr, prefix: &str) -> Option<OsString> {
        let wide: Vec<u16> = arg.encode_wide().collect();
        let prefix: Vec<u16> = prefix.encode_utf16().collect();
        wide.strip_prefix(prefix.as_slice())
            .map(OsString::from_wide)
    }

    fn parse_args(args: &[OsString]) -> Result<Command, String> {
        let Some(subcommand) = args.first() else {
            return Err("missing subcommand".to_owned());
        };

        if subcommand == "-h" || subcommand == "--help" {
            return Ok(Command::Help);
        }

        if subcommand != "record" {
            return Err(format!("unknown subcommand '{}'", subcommand.display()));
        }

        let mut seconds: Option<u64> = None;
        let mut out: Option<PathBuf> = None;
        let mut facts = false;
        let mut until_stdin_closes = false;

        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            if arg == "-h" || arg == "--help" {
                return Ok(Command::Help);
            } else if arg == "--facts" {
                facts = true;
            } else if arg == "--until-stdin-closes" {
                until_stdin_closes = true;
            } else if arg == "--seconds" {
                let value = rest
                    .next()
                    .ok_or_else(|| "missing value for --seconds".to_owned())?;
                seconds = Some(parse_seconds(value)?);
            } else if let Some(value) = strip_option(arg, "--seconds=") {
                seconds = Some(parse_seconds(&value)?);
            } else if arg == "--out" {
                let value = rest
                    .next()
                    .ok_or_else(|| "missing value for --out".to_owned())?;
                out = Some(parse_out(value)?);
            } else if let Some(value) = strip_option(arg, "--out=") {
                out = Some(parse_out(&value)?);
            } else {
                return Err(format!("unknown argument '{}'", arg.display()));
            }
        }

        if seconds.is_none() && !until_stdin_closes {
            return Err("missing required option --seconds".to_owned());
        }
        let out = out.ok_or_else(|| "missing required option --out".to_owned())?;

        Ok(Command::Record(RecordArgs {
            seconds,
            until_stdin_closes,
            out,
            facts,
        }))
    }

    fn parse_out(value: &OsStr) -> Result<PathBuf, String> {
        if value.is_empty() {
            return Err("--out path cannot be empty".to_owned());
        }
        Ok(PathBuf::from(value))
    }

    fn parse_seconds(raw: &OsStr) -> Result<u64, String> {
        let value = raw
            .to_str()
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid --seconds value '{}'", raw.display()))?;
        if value == 0 {
            return Err("--seconds must be at least 1".to_owned());
        }
        Ok(value)
    }

    /// Creates the output file, never overwriting an existing one.
    fn create_output(path: &Path) -> Result<File, String> {
        File::create_new(path).map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                format!(
                    "'{}' already exists; choose a new file for --out",
                    path.display()
                )
            } else {
                format!("failed to create '{}': {err}", path.display())
            }
        })
    }

    /// CPU use over the window as a percentage of one logical core.
    fn cpu_percent(cpu_seconds: f64, window_seconds: f64) -> f64 {
        if window_seconds > 0.0 {
            cpu_seconds / window_seconds * 100.0
        } else {
            0.0
        }
    }

    fn share_percent(part: u64, total: u64) -> f64 {
        if total > 0 {
            part as f64 / total as f64 * 100.0
        } else {
            0.0
        }
    }

    fn run_record(args: &RecordArgs) -> ExitCode {
        if !is_elevated() {
            eprintln!("Run this command as administrator.");
            return ExitCode::from(2);
        }

        let out_file = match create_output(&args.out) {
            Ok(f) => f,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(1);
            }
        };

        let (writer_tx, writer_rx) = mpsc::sync_channel::<Event>(WRITER_CHANNEL_CAPACITY);
        let writer_handle = match thread::Builder::new()
            .name("tripwarden-writer".to_owned())
            .spawn(move || write_event_log(out_file, writer_rx))
        {
            Ok(handle) => handle,
            Err(err) => {
                eprintln!("failed to spawn writer thread: {err}");
                return ExitCode::from(1);
            }
        };

        let channel_lost = Arc::new(AtomicU64::new(0));
        let summary_writer_tx = writer_tx.clone();

        let (facts_tx_slot, facts_handle) = if args.facts {
            let (facts_tx, facts_rx) = mpsc::sync_channel::<String>(FACTS_CHANNEL_CAPACITY);
            let facts_writer_tx = writer_tx.clone();
            let facts_lost = Arc::clone(&channel_lost);
            let handle = match thread::Builder::new()
                .name("tripwarden-facts".to_owned())
                .spawn(move || run_facts_worker(facts_rx, facts_writer_tx, facts_lost))
            {
                Ok(h) => h,
                Err(err) => {
                    eprintln!("failed to spawn file-facts thread: {err}");
                    return ExitCode::from(1);
                }
            };
            (Some(Arc::new(Mutex::new(Some(facts_tx)))), Some(handle))
        } else {
            (None, None)
        };

        let etw_writer_tx = Arc::new(Mutex::new(Some(writer_tx)));
        let cb_writer_tx = Arc::clone(&etw_writer_tx);
        let cb_facts_tx = facts_tx_slot.clone();
        let cb_lost = Arc::clone(&channel_lost);
        let started_counts = Arc::new(StartedCounts::default());
        let cb_counts = Arc::clone(&started_counts);
        // One snapshot before the trace and one after it, so that no running process is missed.
        let process_table = Arc::new(Mutex::new(ProcessTable::new(snapshot_processes())));
        let cb_table = Arc::clone(&process_table);

        let window_start = Instant::now();
        let cpu_at_start = process_cpu_seconds();
        let trace = match ProcessTrace::start(SESSION_NAME, move |event| {
            let (log_event, facts_path) = match event {
                RawEvent::Started(proc_info) => {
                    cb_counts.total.fetch_add(1, Ordering::Relaxed);
                    if proc_info.image.is_none() {
                        cb_counts.without_image.fetch_add(1, Ordering::Relaxed);
                    }
                    if proc_info.command_line.is_none() {
                        cb_counts
                            .without_command_line
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let at = Timestamp(proc_info.time_ms);
                    let Ok(mut table) = cb_table.lock() else {
                        return;
                    };
                    let (process, parent) = table.start(proc_info.pid, proc_info.parent_pid, at);
                    let facts_path = proc_info.image.clone();
                    let event = Event {
                        at,
                        kind: EventKind::ProcessStarted {
                            process,
                            parent,
                            image: proc_info.image.map(event_path),
                            command_line: proc_info.command_line,
                        },
                    };
                    (Some(event), facts_path)
                }
                RawEvent::Ended { pid, time_ms } => {
                    let at = Timestamp(time_ms);
                    let ended = cb_table.lock().ok().and_then(|mut t| t.end(pid, at));
                    let event = ended.map(|process| Event {
                        at,
                        kind: EventKind::ProcessEnded { process },
                    });
                    (event, None)
                }
            };

            if let Some(event) = log_event
                && let Ok(guard) = cb_writer_tx.lock()
                && let Some(tx) = guard.as_ref()
                && tx.try_send(event).is_err()
            {
                cb_lost.fetch_add(1, Ordering::Relaxed);
            }

            if let (Some(path), Some(facts_slot)) = (facts_path, &cb_facts_tx)
                && let Ok(guard) = facts_slot.lock()
                && let Some(tx) = guard.as_ref()
                && tx.try_send(path).is_err()
            {
                cb_lost.fetch_add(1, Ordering::Relaxed);
            }
        }) {
            Ok(trace) => trace,
            Err(err) => {
                // Close writer and worker threads before removing the empty output file.
                if let Some(slot) = facts_tx_slot
                    && let Ok(mut guard) = slot.lock()
                {
                    guard.take();
                }
                if let Ok(mut guard) = etw_writer_tx.lock() {
                    guard.take();
                }
                drop(summary_writer_tx);
                if let Some(handle) = facts_handle {
                    let _ = handle.join();
                }
                let _ = writer_handle.join();
                let _ = std::fs::remove_file(&args.out);
                if err.is_access_denied() {
                    eprintln!("Run this command as administrator.");
                    return ExitCode::from(2);
                }
                eprintln!("failed to start process trace: {err}");
                return ExitCode::from(1);
            }
        };

        // Locked while the snapshot is taken: no event can change the table in between.
        if let Ok(mut table) = process_table.lock() {
            table.seed(snapshot_processes());
        }

        wait_for_end(args);

        let recording_seconds = window_start.elapsed().as_secs_f64();
        let cpu_at_end = process_cpu_seconds();
        let drain_start = Instant::now();

        // A failed stop is reported only after the queued lines are safely on disk.
        let stop_result = trace.stop();

        // Drop the senders held for ETW callbacks so worker threads drain and exit promptly.
        if let Some(slot) = facts_tx_slot
            && let Ok(mut guard) = slot.lock()
        {
            guard.take();
        }
        if let Ok(mut guard) = etw_writer_tx.lock() {
            guard.take();
        }

        if let Some(handle) = facts_handle {
            let _ = handle.join();
        }

        let dropped_channel = channel_lost.load(Ordering::Acquire);
        let etw_lost = stop_result.as_ref().map_or(0, |stats| stats.lost);
        let undecoded = stop_result.as_ref().map_or(0, |stats| stats.undecoded);
        let missing = etw_lost
            .saturating_add(dropped_channel)
            .saturating_add(undecoded);
        if missing > 0 {
            let _ = summary_writer_tx.send(Event {
                at: now_timestamp(),
                kind: EventKind::EventsLost { count: missing },
            });
        }
        drop(summary_writer_tx);

        match writer_handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                eprintln!("failed while writing '{}': {err}", args.out.display());
                return ExitCode::from(1);
            }
            Err(_) => {
                eprintln!("writer thread terminated unexpectedly");
                return ExitCode::from(1);
            }
        }

        let trace_stats = match stop_result {
            Ok(stats) => stats,
            Err(err) => {
                eprintln!("failed to stop process trace: {err}");
                return ExitCode::from(1);
            }
        };

        let drain_seconds = drain_start.elapsed().as_secs_f64();
        let cpu_total = process_cpu_seconds().unwrap_or(0.0);
        let cpu_seconds = cpu_at_end.unwrap_or(0.0) - cpu_at_start.unwrap_or(0.0);
        let cpu_percent_core = cpu_percent(cpu_seconds, recording_seconds);
        let peak_private_mb = peak_private_memory_mb().unwrap_or(0.0);

        let total_lost = trace_stats.lost.saturating_add(dropped_channel);

        println!("received: {}", trace_stats.received);
        if dropped_channel > 0 {
            println!(
                "lost: {total_lost} (etw: {}, channel: {dropped_channel})",
                trace_stats.lost
            );
        } else {
            println!("lost: {total_lost}");
        }
        println!("undecoded: {}", trace_stats.undecoded);
        let started = started_counts.total.load(Ordering::Acquire);
        let without_image = started_counts.without_image.load(Ordering::Acquire);
        let without_command_line = started_counts.without_command_line.load(Ordering::Acquire);
        println!("started: {started}");
        println!(
            "started_without_image: {without_image} ({:.1}%)",
            share_percent(without_image, started)
        );
        println!(
            "started_without_command_line: {without_command_line} ({:.1}%)",
            share_percent(without_command_line, started)
        );
        println!("recording_seconds: {recording_seconds:.2}");
        println!("drain_seconds: {drain_seconds:.2}");
        println!("cpu_seconds: {cpu_seconds:.4}");
        println!("cpu_percent_core: {cpu_percent_core:.2}%");
        println!("cpu_seconds_total: {cpu_total:.4}");
        println!("peak_private_mb: {peak_private_mb:.2}");

        ExitCode::SUCCESS
    }

    /// Blocks while the trace records: for `--seconds`, or less if stdin is watched and closes.
    fn wait_for_end(args: &RecordArgs) {
        let limit = args.seconds.map(Duration::from_secs);
        if !args.until_stdin_closes {
            thread::sleep(limit.unwrap_or_default());
            return;
        }

        let (closed_tx, closed_rx) = mpsc::channel::<()>();
        let reader = thread::Builder::new()
            .name("tripwarden-stdin".to_owned())
            .spawn(move || {
                // A read error counts as closed: nobody can ask us to stop any more.
                let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
                drop(closed_tx);
            });
        if let Err(err) = reader {
            eprintln!("failed to spawn stdin thread: {err}");
            return;
        }

        // Whoever waits for this line may already be gone; the recording still ends cleanly.
        let mut stdout = io::stdout();
        let _ = writeln!(stdout, "recording").and_then(|()| stdout.flush());

        match limit {
            Some(limit) => {
                let _ = closed_rx.recv_timeout(limit);
            }
            None => {
                let _ = closed_rx.recv();
            }
        }
    }

    fn write_event_log(file: File, rx: mpsc::Receiver<Event>) -> io::Result<()> {
        let mut writer = BufWriter::new(file);
        write_header(&mut writer)?;
        for event in rx {
            write_event(&mut writer, &event)?;
        }
        writer.flush()
    }

    fn run_facts_worker(
        rx: mpsc::Receiver<String>,
        writer_tx: SyncSender<Event>,
        channel_lost: Arc<AtomicU64>,
    ) {
        // SAFETY: enables background I/O and CPU scheduling priority for this worker thread.
        let bg_enabled =
            unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0 };

        let mut cache: HashMap<String, FileStamp> = HashMap::new();

        for path in rx {
            // What to remember once the facts are queued.
            let mut examined = None;
            // Opening a UNC path would reach the network, so its facts stay unknown.
            let facts = if path.starts_with(r"\\") {
                FileFacts {
                    path: event_path(path),
                    sha256: None,
                    signature: None,
                    from_internet: None,
                    hidden: None,
                }
            } else {
                let key = path.to_ascii_lowercase();
                let stamp = std::fs::metadata(&path).ok().map(|meta| FileStamp {
                    size: meta.len(),
                    modified: meta.modified().ok(),
                });

                if let Some(ref current_stamp) = stamp
                    && cache.get(&key) == Some(current_stamp)
                {
                    continue;
                }

                let raw = file_facts(Path::new(&path));
                // An unreadable (for example locked) file is retried next time.
                if raw.sha256.is_some()
                    && let Some(current_stamp) = stamp
                {
                    examined = Some((key, current_stamp));
                }
                to_file_facts(event_path(path), raw)
            };

            let event = Event {
                at: now_timestamp(),
                kind: EventKind::FileFacts { facts },
            };

            if writer_tx.try_send(event).is_err() {
                channel_lost.fetch_add(1, Ordering::Relaxed);
            } else if let Some((key, stamp)) = examined {
                if cache.len() >= FACTS_CACHE_CAPACITY {
                    cache.clear();
                }
                cache.insert(key, stamp);
            }
        }

        if bg_enabled {
            // SAFETY: restores normal thread priority before exit after THREAD_MODE_BACKGROUND_BEGIN.
            unsafe {
                SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
            }
        }
    }

    fn is_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: opens the current process access token for querying elevation; closed by OwnedHandle.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return false;
        }
        let _guard = OwnedHandle(token);

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut return_len: u32 = 0;
        // SAFETY: `token` is open with TOKEN_QUERY and `elevation` matches TokenElevation's size.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_len,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }

    fn process_cpu_seconds() -> Option<f64> {
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        // SAFETY: queries CPU times for the current process pseudo-handle into valid stack FILETIMEs.
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return None;
        }
        let total_100ns = filetime_to_u64(kernel).saturating_add(filetime_to_u64(user));
        Some(total_100ns as f64 / 10_000_000.0)
    }

    fn peak_private_memory_mb() -> Option<f64> {
        let mut counters = PROCESS_MEMORY_COUNTERS_EX {
            cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            ..Default::default()
        };
        // SAFETY: `counters` has `cb` set to PROCESS_MEMORY_COUNTERS_EX's size as required by Win32.
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX)
                    .cast::<PROCESS_MEMORY_COUNTERS>(),
                counters.cb,
            )
        };
        if ok == 0 {
            return None;
        }
        let peak_bytes = counters.PeakPagefileUsage.max(counters.PrivateUsage);
        Some(peak_bytes as f64 / (1024.0 * 1024.0))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn s(items: &[&str]) -> Vec<OsString> {
            items.iter().map(OsString::from).collect()
        }

        #[test]
        fn parses_record_args() {
            let parsed = parse_args(&s(&[
                "record",
                "--seconds",
                "30",
                "--out",
                "events.jsonl",
                "--facts",
            ]))
            .expect("parse valid record args");
            assert_eq!(
                parsed,
                Command::Record(RecordArgs {
                    seconds: Some(30),
                    until_stdin_closes: false,
                    out: PathBuf::from("events.jsonl"),
                    facts: true,
                })
            );
        }

        #[test]
        fn parses_equals_syntax_without_facts() {
            let parsed = parse_args(&s(&["record", "--seconds=5", "--out=out.jsonl"]))
                .expect("parse equals syntax");
            assert_eq!(
                parsed,
                Command::Record(RecordArgs {
                    seconds: Some(5),
                    until_stdin_closes: false,
                    out: PathBuf::from("out.jsonl"),
                    facts: false,
                })
            );
        }

        #[test]
        fn rejects_invalid_args() {
            assert!(parse_args(&s(&[])).is_err());
            assert!(parse_args(&s(&["status"])).is_err());
            assert!(parse_args(&s(&["record", "--seconds", "0", "--out", "a.jsonl"])).is_err());
            assert!(parse_args(&s(&["record", "--seconds", "5"])).is_err());
            assert!(parse_args(&s(&["record", "--out", "a.jsonl"])).is_err());
            assert!(
                parse_args(&s(&[
                    "record",
                    "--seconds",
                    "5",
                    "--out",
                    "a.jsonl",
                    "--bogus"
                ]))
                .is_err()
            );
        }

        #[test]
        fn until_stdin_closes_makes_seconds_optional() {
            for (extra, seconds) in [(&[][..], None), (&["--seconds", "9"][..], Some(9))] {
                let mut args = s(&["record", "--until-stdin-closes", "--out", "a.jsonl"]);
                args.extend(s(extra));
                assert_eq!(
                    parse_args(&args),
                    Ok(Command::Record(RecordArgs {
                        seconds,
                        until_stdin_closes: true,
                        out: PathBuf::from("a.jsonl"),
                        facts: false,
                    }))
                );
            }
            assert!(parse_args(&s(&["record", "--until-stdin-closes"])).is_err());
        }

        #[test]
        fn non_unicode_arguments_are_handled_without_panic() {
            let lone_surrogate = OsString::from_wide(&[0xD800]);
            let mut joined = OsString::from("--out=");
            joined.push(&lone_surrogate);

            for out in [
                vec![OsString::from("--out"), lone_surrogate.clone()],
                vec![joined],
            ] {
                let mut args = s(&["record", "--seconds", "1"]);
                args.extend(out);
                assert_eq!(
                    parse_args(&args),
                    Ok(Command::Record(RecordArgs {
                        seconds: Some(1),
                        until_stdin_closes: false,
                        out: PathBuf::from(&lone_surrogate),
                        facts: false,
                    }))
                );
            }

            assert!(parse_args(std::slice::from_ref(&lone_surrogate)).is_err());
            let mut args = s(&["record", "--seconds"]);
            args.push(lone_surrogate);
            assert!(parse_args(&args).is_err());
        }

        #[test]
        fn output_file_is_never_overwritten() {
            let path = std::env::temp_dir().join(format!(
                "tripwarden-output-test-{}.jsonl",
                std::process::id()
            ));
            std::fs::write(&path, b"keep me").expect("write file");

            let refused = create_output(&path);
            let contents = std::fs::read(&path).expect("read file");
            let _ = std::fs::remove_file(&path);

            assert!(refused.is_err_and(|msg| msg.contains("already exists")));
            assert_eq!(contents, b"keep me");
        }

        #[test]
        fn reads_current_process_metrics() {
            assert!(process_cpu_seconds().is_some());
            let mem_mb = peak_private_memory_mb().expect("query process memory");
            assert!(mem_mb > 0.0);
        }

        #[test]
        fn facts_worker_caches_by_path_size_and_mtime() {
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("tripwarden-cache-test-{pid}.bin"));
            let sentinel =
                std::env::temp_dir().join(format!("tripwarden-cache-sentinel-{pid}.bin"));
            std::fs::write(&path, b"first version").expect("write initial file");
            std::fs::write(&sentinel, b"sentinel").expect("write sentinel file");
            let path_str = path.to_string_lossy().into_owned();
            let sentinel_str = sentinel.to_string_lossy().into_owned();

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            let lost = Arc::new(AtomicU64::new(0));
            let lost_worker = Arc::clone(&lost);

            let handle = thread::spawn(move || run_facts_worker(facts_rx, writer_tx, lost_worker));

            // Send the same unchanged file twice, followed by a sentinel so we know the duplicate
            // was processed and skipped before we mutate the file on disk.
            facts_tx.send(path_str.clone()).expect("send first");
            facts_tx.send(path_str.clone()).expect("send duplicate");
            facts_tx.send(sentinel_str).expect("send sentinel");

            let first = writer_rx.recv().expect("receive first FileFacts");
            let sentinel_event = writer_rx.recv().expect("receive sentinel FileFacts");
            assert!(matches!(
                sentinel_event.kind,
                EventKind::FileFacts { ref facts }
                    if facts.path.text.ends_with(&format!("tripwarden-cache-sentinel-{pid}.bin"))
            ));

            // Modify size so the cache invalidates and emits a second FileFacts event.
            std::fs::write(&path, b"second longer version").expect("rewrite file");
            facts_tx.send(path_str).expect("send updated");
            drop(facts_tx);

            let second = writer_rx.recv().expect("receive updated FileFacts");
            assert!(
                writer_rx.recv().is_err(),
                "expected no extra FileFacts events"
            );

            handle.join().expect("join facts worker");
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&sentinel);
            assert_eq!(lost.load(Ordering::Acquire), 0);

            match (first.kind, second.kind) {
                (EventKind::FileFacts { facts: f1 }, EventKind::FileFacts { facts: f2 }) => {
                    assert!(f1.sha256.is_some());
                    assert!(f2.sha256.is_some());
                    assert_ne!(f1.sha256, f2.sha256);
                }
                _ => panic!("expected FileFacts events"),
            }
        }

        fn facts_events(paths: &[String]) -> Vec<Event> {
            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            let (writer_tx, writer_rx) = mpsc::sync_channel(8);
            for path in paths {
                facts_tx.send(path.clone()).expect("queue path");
            }
            drop(facts_tx);
            run_facts_worker(facts_rx, writer_tx, Arc::new(AtomicU64::new(0)));
            writer_rx.iter().collect()
        }

        #[test]
        fn facts_worker_retries_a_locked_file() {
            use std::os::windows::fs::OpenOptionsExt;

            let path = std::env::temp_dir()
                .join(format!("tripwarden-locked-test-{}.bin", std::process::id()));
            std::fs::write(&path, b"locked").expect("write file");
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path)
                .expect("lock file");
            let path_str = path.to_string_lossy().into_owned();

            let events = facts_events(&[path_str.clone(), path_str]);

            drop(lock);
            let _ = std::fs::remove_file(&path);
            assert_eq!(
                events.len(),
                2,
                "a file that was not hashed must be retried"
            );
        }

        #[test]
        fn facts_dropped_by_a_full_writer_are_not_cached() {
            let pid = std::process::id();
            let paths = ["a", "b"].map(|name| {
                let path = std::env::temp_dir().join(format!("tripwarden-full-{name}-{pid}.bin"));
                std::fs::write(&path, name).expect("write file");
                path
            });
            let [first, second] = paths.each_ref().map(|p| p.to_string_lossy().into_owned());

            let (facts_tx, facts_rx) = mpsc::sync_channel(8);
            // Room for one event only, and nobody reads while the worker runs.
            let (writer_tx, _writer_rx) = mpsc::sync_channel(1);
            for path in [first, second.clone(), second] {
                facts_tx.send(path).expect("queue path");
            }
            drop(facts_tx);
            let lost = Arc::new(AtomicU64::new(0));
            run_facts_worker(facts_rx, writer_tx, Arc::clone(&lost));
            for path in paths {
                let _ = std::fs::remove_file(path);
            }

            assert_eq!(
                lost.load(Ordering::Acquire),
                2,
                "both sends of b must be tried"
            );
        }

        #[test]
        fn a_replaced_character_marks_the_path_as_altered() {
            assert!(!event_path(r"C:\Users\user\a.exe".to_owned()).lossy);
            assert!(event_path("C:\\\u{FFFD}.exe".to_owned()).lossy);
        }

        #[test]
        fn facts_worker_does_not_open_unc_paths() {
            let path = std::env::temp_dir()
                .join(format!("tripwarden-unc-test-{}.bin", std::process::id()));
            std::fs::write(&path, b"reachable through a \\\\ prefix").expect("write file");
            // A verbatim path is local but starts with two backslashes, like a UNC path.
            let unc_like = format!(r"\\?\{}", path.display());

            let events = facts_events(&[unc_like]);

            let _ = std::fs::remove_file(&path);
            assert!(matches!(
                events.as_slice(),
                [Event {
                    kind: EventKind::FileFacts {
                        facts: FileFacts {
                            sha256: None,
                            signature: None,
                            from_internet: None,
                            hidden: None,
                            ..
                        }
                    },
                    ..
                }]
            ));
        }
    }
}
