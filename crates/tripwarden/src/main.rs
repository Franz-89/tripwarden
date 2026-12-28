use std::process::ExitCode;

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("tripwarden only runs on Windows.");
    ExitCode::from(1)
}

#[cfg(windows)]
fn main() -> ExitCode {
    // Before anything else can load a library by name.
    // SAFETY: only narrows where this process looks for libraries.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
        };
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    win_cli::run()
}

#[cfg(windows)]
mod client;
#[cfg(windows)]
mod commands;
#[cfg(windows)]
mod evaluate;
#[cfg(windows)]
mod installed;
#[cfg(windows)]
mod service;

#[cfg(windows)]
mod win_cli {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, BufWriter, IsTerminal, Write};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{OnceLock, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use tripwarden_cli::{
        Around, Exit, Failure, Invocation, Link, LinkError, Parsed, StdTree, SystemClock, Task,
        UsageError, handles, write_help, write_usage_error,
    };
    use tripwarden_core::{AutostartKind, Event, EventKind, write_event, write_header};
    use tripwarden_win::autostart::{Inventory, inventory};
    use tripwarden_win::install::{self, Remove};
    use tripwarden_win::pipe::PIPE_NAME;
    use tripwarden_win::{Collector, CollectorOptions};

    use crate::client;
    use crate::commands::{self, Session};
    use crate::service::{self, Stopper, one_line};
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Console::{CTRL_CLOSE_EVENT, SetConsoleCtrlHandler};
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcessToken,
    };

    const WRITER_CHANNEL_CAPACITY: usize = 4096;
    const SESSION_NAME: &str = "TripwardenRecord";
    const SCAN_UNAVAILABLE: &str =
        "`scan` is not available yet: this version cannot scan files on request.";

    #[derive(Debug, PartialEq, Eq)]
    enum Command {
        Help(Option<&'static str>),
        Record(RecordArgs),
        Autostarts {
            count_only: bool,
        },
        Evaluate {
            recording: PathBuf,
            details: bool,
        },
        Run {
            data: PathBuf,
            pipe: String,
            unsafe_data_folder: bool,
            update_rules: bool,
        },
        /// One that asks the service, read by the library.
        Ask(Invocation),
        /// The service cannot answer it yet.
        Scan,
        Service,
        Install {
            start: bool,
        },
        Uninstall(Remove),
        Start,
        Stop,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct RecordArgs {
        /// `None` only together with `until_stdin_closes`.
        seconds: Option<u64>,
        until_stdin_closes: bool,
        out: PathBuf,
        facts: bool,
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
            Ok(Command::Help(topic)) => {
                // A reader that goes away has what it wanted.
                let _ = print_help(topic, &mut io::stdout().lock());
                ExitCode::SUCCESS
            }
            Ok(Command::Record(record_args)) => run_record(&record_args),
            Ok(Command::Autostarts { count_only }) => run_autostarts(count_only),
            Ok(Command::Evaluate { recording, details }) => {
                let mut out = BufWriter::new(io::stdout().lock());
                let result = crate::evaluate::evaluate(&recording, details, &mut out)
                    .and_then(|()| out.flush().map_err(|error| error.to_string()));
                match result {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(message) => {
                        eprintln!("{message}");
                        ExitCode::from(1)
                    }
                }
            }
            Ok(Command::Run {
                data,
                pipe,
                unsafe_data_folder,
                update_rules,
            }) => run_service(&data, pipe, unsafe_data_folder, update_rules),
            Ok(Command::Ask(invocation)) => run_command(&invocation),
            Ok(Command::Scan) => {
                eprintln!("{SCAN_UNAVAILABLE}");
                ExitCode::from(1)
            }
            Ok(Command::Service) => {
                ExitCode::from(said(crate::installed::run().map(|()| Vec::new()), true))
            }
            Ok(Command::Install { start }) => {
                let elevated = is_elevated();
                ExitCode::from(said(
                    std::env::current_exe()
                        .map_err(|error| format!("this program cannot be found: {error}"))
                        .and_then(|program| install::install(&program, elevated, start)),
                    elevated,
                ))
            }
            Ok(Command::Uninstall(remove)) => {
                let elevated = is_elevated();
                ExitCode::from(said(install::uninstall(elevated, remove), elevated))
            }
            Ok(Command::Start) => {
                let elevated = is_elevated();
                ExitCode::from(said(install::start(elevated), elevated))
            }
            Ok(Command::Stop) => {
                let elevated = is_elevated();
                ExitCode::from(said(install::stop(elevated), elevated))
            }
            Err(error) => wrong_use(&error),
        }
    }

    fn print_help(topic: Option<&str>, out: &mut impl Write) -> io::Result<()> {
        write_help(topic, out)?;
        // The library knows `scan`; the service does not answer it yet.
        if matches!(topic, None | Some("scan")) {
            writeln!(out, "\n{SCAN_UNAVAILABLE}")?;
        }
        Ok(())
    }

    fn wrong_use(error: &UsageError) -> ExitCode {
        let exit = write_usage_error(error, &mut io::stdout().lock());
        if !error.json {
            eprintln!("error: {}", one_line(&error.message));
            eprintln!("see `tripwarden help`");
        }
        ExitCode::from(exit.code())
    }

    /// Returns the value of an `--option=value` argument, without requiring valid Unicode.
    fn strip_option(arg: &OsStr, prefix: &str) -> Option<OsString> {
        let wide: Vec<u16> = arg.encode_wide().collect();
        let prefix: Vec<u16> = prefix.encode_utf16().collect();
        wide.strip_prefix(prefix.as_slice())
            .map(OsString::from_wide)
    }

    fn parse_args(args: &[OsString]) -> Result<Command, UsageError> {
        let first = args.first().and_then(|arg| arg.to_str());
        if first == Some("scan") {
            let help = args.iter().any(|arg| arg == "-h" || arg == "--help");
            return Ok(if help {
                Command::Help(Some("scan"))
            } else {
                Command::Scan
            });
        }
        if matches!(first, Some("help" | "-h" | "--help")) || first.is_some_and(handles) {
            return Ok(match tripwarden_cli::parse(args)? {
                Parsed::Help(topic) => Command::Help(topic),
                Parsed::Run(invocation) => Command::Ask(invocation),
            });
        }
        parse_own(args).map_err(|message| UsageError {
            command: None,
            json: false,
            message,
        })
    }

    /// The commands that are of this program only.
    fn parse_own(args: &[OsString]) -> Result<Command, String> {
        let Some(subcommand) = args.first() else {
            return Err("missing subcommand".to_owned());
        };

        if subcommand == "autostarts" {
            return parse_autostarts(&args[1..]);
        }

        if subcommand == "evaluate" {
            return parse_evaluate(&args[1..]);
        }

        if subcommand == "run" {
            return parse_run(&args[1..]);
        }

        if ["service", "install", "uninstall", "start", "stop"]
            .iter()
            .any(|name| subcommand == name)
        {
            return parse_installation(subcommand, &args[1..]);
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
                return Ok(Command::Help(Some("record")));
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

    fn parse_autostarts(args: &[OsString]) -> Result<Command, String> {
        let mut count_only = false;
        for arg in args {
            if arg == "-h" || arg == "--help" {
                return Ok(Command::Help(Some("autostarts")));
            } else if arg == "--count" {
                count_only = true;
            } else {
                return Err(format!("unknown argument '{}'", arg.display()));
            }
        }
        Ok(Command::Autostarts { count_only })
    }

    fn parse_run(args: &[OsString]) -> Result<Command, String> {
        let mut data = None;
        let mut pipe = PIPE_NAME.to_owned();
        let mut unsafe_data_folder = false;
        let mut update_rules = false;
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            if arg == "-h" || arg == "--help" {
                return Ok(Command::Help(Some("run")));
            } else if arg == "--pipe" {
                pipe = rest
                    .next()
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "missing or invalid value for --pipe".to_owned())?
                    .to_owned();
            } else if arg == "--unsafe-data-folder" {
                unsafe_data_folder = true;
            } else if arg == "--update-rules" {
                update_rules = true;
            } else if arg == "--data" {
                let value = rest
                    .next()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| "missing value for --data".to_owned())?;
                data = Some(PathBuf::from(value));
            } else {
                return Err(format!("unknown argument '{}'", arg.display()));
            }
        }
        let data = data.ok_or_else(|| "missing required option --data".to_owned())?;
        Ok(Command::Run {
            data,
            pipe,
            unsafe_data_folder,
            update_rules,
        })
    }

    fn parse_installation(subcommand: &OsStr, args: &[OsString]) -> Result<Command, String> {
        let (mut start, mut remove) = (false, Remove::default());
        for arg in args {
            if arg == "-h" || arg == "--help" {
                let name = ["service", "install", "uninstall", "start", "stop"]
                    .into_iter()
                    .find(|name| subcommand == *name);
                return Ok(Command::Help(name));
            } else if arg == "--start" && subcommand == "install" {
                start = true;
            } else if arg == "--delete-data" && subcommand == "uninstall" {
                remove.data = true;
            } else if arg == "--delete-quarantine-too" && subcommand == "uninstall" {
                remove.quarantine = true;
            } else {
                return Err(format!("unknown argument '{}'", arg.display()));
            }
        }
        if remove.quarantine && !remove.data {
            return Err("--delete-quarantine-too needs --delete-data".to_owned());
        }
        Ok(match subcommand.to_str() {
            Some("service") => Command::Service,
            Some("install") => Command::Install { start },
            Some("uninstall") => Command::Uninstall(remove),
            Some("start") => Command::Start,
            _ => Command::Stop,
        })
    }

    /// Prints what a command of the installation did, or why it did not, and returns the code
    /// to end with.
    fn said(result: Result<Vec<String>, String>, elevated: bool) -> u8 {
        match result {
            Ok(lines) => {
                for line in lines {
                    println!("{}", one_line(&line));
                }
                0
            }
            Err(message) => {
                for line in message.lines() {
                    eprintln!("{}", one_line(line));
                }
                if elevated { 1 } else { 2 }
            }
        }
    }

    /// Set by Ctrl+C while `check` or `watch` follows the service.
    static INTERRUPTED: AtomicBool = AtomicBool::new(false);

    /// The first time the command ends in order, `check` stopping its check; the second time the
    /// signal is left to Windows.
    unsafe extern "system" fn on_interrupt(_: u32) -> i32 {
        i32::from(!INTERRUPTED.swap(true, Ordering::SeqCst))
    }

    fn run_command(invocation: &Invocation) -> ExitCode {
        let checks = matches!(invocation.task, Task::Check { stop: false, .. });
        if (checks || matches!(invocation.task, Task::Watch(_)))
            // SAFETY: the handler is a function of this program and stays valid for its whole
            // life.
            && unsafe { SetConsoleCtrlHandler(Some(on_interrupt), 1) } == 0
            && checks
        {
            eprintln!("Ctrl+C will leave the check running.");
        }
        let pipe = invocation.pipe.as_deref().unwrap_or(PIPE_NAME);
        let console = io::stdin().is_terminal();
        let mut session = Session {
            input: &mut io::stdin().lock(),
            console,
            elevated: is_elevated(),
            interrupted: &INTERRUPTED,
        };
        let ended = dispatch(
            invocation,
            || client::connect(pipe),
            || client::connect_for_text(pipe),
            &mut session,
            &mut io::stdout().lock(),
        );
        match ended {
            Ok(exit) => ExitCode::from(exit.code()),
            Err(failure) => {
                eprintln!("{}", failure.message);
                ExitCode::from(failure.exit.code())
            }
        }
    }

    /// Carries out a command over one of the two connections: `scripted` for what the library
    /// writes, `text` for the commands whose text is of this program.
    fn dispatch<S: Link, T: Link>(
        invocation: &Invocation,
        scripted: impl FnMut() -> Result<S, LinkError>,
        text: impl FnOnce() -> Result<T, Failure>,
        session: &mut Session,
        out: &mut impl Write,
    ) -> Result<Exit, Failure> {
        let interrupted = session.interrupted;
        let around = Around {
            elevated: session.elevated,
            clock: &SystemClock,
            interrupted: &|| interrupted.load(Ordering::SeqCst),
            tree: &StdTree,
        };
        // Without an answer, what it writes is the text of this program.
        tripwarden_cli::run(invocation, scripted, &around, out)
            .unwrap_or_else(|| commands::perform(text, &invocation.task, session, out))
    }

    /// What Ctrl+C stops.
    static STOPPER: OnceLock<Stopper> = OnceLock::new();
    static STOP_ASKED: AtomicBool = AtomicBool::new(false);

    /// Runs on a thread that Windows makes. The first time it stops the service in order; the
    /// second time it leaves the signal to Windows, which ends the program at once.
    unsafe extern "system" fn on_console_signal(signal: u32) -> i32 {
        if STOP_ASKED.swap(true, Ordering::SeqCst) {
            return 0;
        }
        let Some(stopper) = STOPPER.get() else {
            return 0;
        };
        stopper.stop();
        if signal == CTRL_CLOSE_EVENT {
            // Returning would end the program now: it ends by itself once stopped.
            thread::sleep(Duration::from_secs(20));
        }
        1
    }

    fn run_service(
        data: &Path,
        pipe: String,
        unsafe_data_folder: bool,
        update_rules: bool,
    ) -> ExitCode {
        if !is_elevated() {
            eprintln!("Run this command as administrator.");
            return ExitCode::from(2);
        }
        let data = match std::path::absolute(data) {
            Ok(data) => data,
            Err(err) => {
                eprintln!("error: the data folder: {err}");
                return ExitCode::from(1);
            }
        };
        let stopper = STOPPER.get_or_init(Stopper::default);
        // SAFETY: the handler is a function of this program and stays valid for its whole life.
        if unsafe { SetConsoleCtrlHandler(Some(on_console_signal), 1) } == 0 {
            eprintln!("Ctrl+C will end the service without stopping it in order.");
        }
        println!("running; Ctrl+C stops");
        let options = service::Options {
            data,
            pipe,
            session: service::run_session(),
            unsafe_data_folder,
            update_rules,
        };
        match service::run(&options, stopper) {
            Ok(()) => {
                println!("stopped");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{}", one_line(&message));
                ExitCode::from(1)
            }
        }
    }

    fn run_autostarts(count_only: bool) -> ExitCode {
        match print_autostarts(&inventory(), count_only, &mut io::stdout().lock()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("failed to print the autostarts: {err}");
                ExitCode::from(1)
            }
        }
    }

    fn print_autostarts(
        found: &Inventory,
        count_only: bool,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if !count_only {
            for entry in &found.entries {
                writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}",
                    kind_name(entry.kind),
                    one_line(&entry.location),
                    one_line(&entry.name),
                    one_line(&entry.command),
                    one_line(entry.target.as_ref().map_or("?", |t| t.text.as_str())),
                )?;
            }
            for failed in &found.failed {
                writeln!(
                    out,
                    "not read: {}: {}",
                    one_line(&failed.source),
                    one_line(&failed.error)
                )?;
            }
        }
        for kind in [
            AutostartKind::RunKey,
            AutostartKind::Winlogon,
            AutostartKind::StartupFolder,
            AutostartKind::ScheduledTask,
            AutostartKind::Service,
            AutostartKind::WmiSubscription,
        ] {
            let entries = found.entries.iter().filter(|e| e.kind == kind);
            let unknown = entries.clone().filter(|e| e.target.is_none()).count();
            writeln!(
                out,
                "{}: {} (without target: {unknown})",
                kind_name(kind),
                entries.count()
            )?;
        }
        writeln!(out, "sources_not_read: {}", found.failed.len())?;
        writeln!(out, "values_not_read: {}", found.unreadable)?;
        out.flush()
    }

    fn kind_name(kind: AutostartKind) -> &'static str {
        match kind {
            AutostartKind::RunKey => "run_key",
            AutostartKind::StartupFolder => "startup_folder",
            AutostartKind::ScheduledTask => "scheduled_task",
            AutostartKind::Service => "service",
            AutostartKind::WmiSubscription => "wmi_subscription",
            AutostartKind::Winlogon => "winlogon",
        }
    }

    fn parse_evaluate(args: &[OsString]) -> Result<Command, String> {
        let mut recording = None;
        let mut details = false;
        for arg in args {
            if arg == "-h" || arg == "--help" {
                return Ok(Command::Help(Some("evaluate")));
            } else if arg == "--details" {
                details = true;
            } else if recording.is_none()
                && !arg.is_empty()
                && !arg.as_encoded_bytes().starts_with(b"-")
            {
                recording = Some(PathBuf::from(arg));
            } else {
                return Err(format!("unknown argument '{}'", arg.display()));
            }
        }
        let recording = recording.ok_or_else(|| "missing the recording".to_owned())?;
        Ok(Command::Evaluate { recording, details })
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

        let options = CollectorOptions {
            session: SESSION_NAME.to_owned(),
            facts: args.facts,
            previous: None,
            data: None,
        };
        let window_start = Instant::now();
        let cpu_at_start = process_cpu_seconds();
        let collector = match Collector::start(options, writer_tx) {
            Ok(collector) => collector,
            Err(err) => {
                // The channel is closed: let the writer finish before removing its empty file.
                let _ = writer_handle.join();
                let _ = std::fs::remove_file(&args.out);
                return trace_failed(err.is_access_denied(), &err.to_string());
            }
        };

        // A recording without the processes is not one: as before, it does not happen.
        if let Some(err) = collector.trace_error() {
            let denied = err.is_access_denied();
            let message = err.to_string();
            // The writer ends once the collector has released the channel.
            let _ = collector.stop();
            let _ = writer_handle.join();
            let _ = std::fs::remove_file(&args.out);
            return trace_failed(denied, &message);
        }

        wait_for_end(args);

        let recording_seconds = window_start.elapsed().as_secs_f64();
        let cpu_at_end = process_cpu_seconds();
        let drain_start = Instant::now();
        let sources = collector.status();

        // A failed stop is reported only after the queued lines are safely on disk.
        let counters = collector.counters();
        let stop_result = collector.stop();

        let written = match writer_handle.join() {
            Ok(Ok(written)) => written,
            Ok(Err(err)) => {
                eprintln!("failed while writing '{}': {err}", args.out.display());
                return ExitCode::from(1);
            }
            Err(_) => {
                eprintln!("writer thread terminated unexpectedly");
                return ExitCode::from(1);
            }
        };

        let stats = match stop_result {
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

        let dropped_channel = counters.channel_lost();
        println!("received: {}", stats.received);
        if dropped_channel > 0 {
            println!(
                "lost: {} (etw: {}, channel: {dropped_channel})",
                stats.lost,
                stats.lost.saturating_sub(dropped_channel)
            );
        } else {
            println!("lost: {}", stats.lost);
        }
        println!("undecoded: {}", stats.undecoded);
        let started = counters.started();
        let without_image = counters.started_without_image();
        let without_command_line = counters.started_without_command_line();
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
        println!("facts_waiting: {}", counters.facts().waiting);
        // After the lines above, which `xtask` reads.
        for (name, count) in written {
            println!("events_{name}: {count}");
        }
        for source in sources {
            let state = source
                .error
                .map_or_else(|| "ok".to_owned(), |error| one_line(&error));
            println!("source_{}: {state}", source.name);
        }

        ExitCode::SUCCESS
    }

    /// Says why nothing is recorded.
    fn trace_failed(access_denied: bool, error: &str) -> ExitCode {
        if access_denied {
            eprintln!("Run this command as administrator.");
            return ExitCode::from(2);
        }
        eprintln!("failed to start process trace: {error}");
        ExitCode::from(1)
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

    /// Writes every event and returns how many there were of each type.
    fn write_event_log(
        file: File,
        rx: mpsc::Receiver<Event>,
    ) -> io::Result<BTreeMap<&'static str, u64>> {
        let mut writer = BufWriter::new(file);
        write_header(&mut writer)?;
        let mut written = BTreeMap::new();
        for event in rx {
            write_event(&mut writer, &event)?;
            *written.entry(type_name(&event.kind)).or_default() += 1;
        }
        writer.flush()?;
        Ok(written)
    }

    fn type_name(kind: &EventKind) -> &'static str {
        match kind {
            EventKind::ProcessStarted { .. } => "process_started",
            EventKind::ProcessEnded { .. } => "process_ended",
            EventKind::ScriptBlock { .. } => "script_block",
            EventKind::DefenderDetection { .. } => "defender_detection",
            EventKind::DefenderState { .. } => "defender_state",
            EventKind::DefenderExclusion { .. } => "defender_exclusion",
            EventKind::Autostart { .. } => "autostart",
            EventKind::BrowserExtension { .. } => "browser_extension",
            EventKind::Proxy { .. } => "proxy",
            EventKind::Hosts { .. } => "hosts",
            EventKind::HostsUnread { .. } => "hosts_unread",
            EventKind::Shortcut { .. } => "shortcut",
            EventKind::FileFacts { .. } => "file_facts",
            EventKind::FileAnalysis { .. } => "file_analysis",
            EventKind::EventsLost { .. } => "events_lost",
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
        use tripwarden_win::pipe::ClientError;

        use super::*;
        use crate::client::tests::Fake;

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
        fn parses_autostarts() {
            for (args, count_only) in [
                (&["autostarts"][..], false),
                (&["autostarts", "--count"], true),
            ] {
                assert_eq!(parse_args(&s(args)), Ok(Command::Autostarts { count_only }));
            }
            assert!(parse_args(&s(&["autostarts", "--bogus"])).is_err());
        }

        #[test]
        fn parses_evaluate() {
            for (args, details) in [
                (&["evaluate", "a.jsonl"][..], false),
                (&["evaluate", "--details", "a.jsonl"], true),
            ] {
                let recording = PathBuf::from("a.jsonl");
                let expected = Command::Evaluate { recording, details };
                assert_eq!(parse_args(&s(args)), Ok(expected));
            }
            for args in [
                &["evaluate"][..],
                &["evaluate", "a", "b"],
                &["evaluate", "--x"],
            ] {
                assert!(parse_args(&s(args)).is_err(), "{args:?}");
            }
        }

        fn invocation(args: &[&str]) -> Invocation {
            match parse_args(&s(args)) {
                Ok(Command::Ask(invocation)) => invocation,
                other => panic!("{args:?}: {other:?}"),
            }
        }

        #[test]
        fn parses_the_service_commands() {
            let pipe = PIPE_NAME.to_owned();
            let status = invocation(&["status"]);
            assert_eq!((status.task, status.pipe), (Task::Status, None));
            let findings = invocation(&["findings", "--pipe", "x", "--json"]);
            assert_eq!(findings.pipe.as_deref(), Some("x"));
            assert!(findings.json);
            assert_eq!(invocation(&["watch"]).task.name(), "watch");
            assert_eq!(
                parse_args(&s(&["run", "--data", "d"])),
                Ok(Command::Run {
                    data: "d".into(),
                    pipe: pipe.clone(),
                    unsafe_data_folder: false,
                    update_rules: false
                })
            );
            assert_eq!(
                parse_args(&s(&["run", "--unsafe-data-folder", "--data", "d"])),
                Ok(Command::Run {
                    data: "d".into(),
                    pipe,
                    unsafe_data_folder: true,
                    update_rules: false
                })
            );
            assert!(matches!(
                parse_args(&s(&["run", "--data", "d", "--update-rules"])),
                Ok(Command::Run {
                    update_rules: true,
                    ..
                })
            ));
            assert!(parse_args(&s(&["status", "--update-rules"])).is_err());
            assert!(parse_args(&s(&["status", "--unsafe-data-folder"])).is_err());
        }

        /// Runs a command of the service as typed, with `scripted` and `text` for the two
        /// connections it can ask for: returns the code it ends with and what it wrote.
        fn ran<'a>(
            args: &[&str],
            elevated: bool,
            scripted: impl FnMut() -> Result<&'a mut Fake, LinkError>,
            text: impl FnOnce() -> Result<&'a mut Fake, Failure>,
        ) -> (u8, String) {
            let mut out = Vec::new();
            let invocation = match parse_args(&s(args)) {
                Ok(Command::Ask(invocation)) => invocation,
                Ok(other) => panic!("{args:?}: {other:?}"),
                Err(error) => {
                    let exit = write_usage_error(&error, &mut out);
                    return (exit.code(), String::from_utf8(out).unwrap());
                }
            };
            let mut session = Session {
                input: &mut "".as_bytes(),
                console: false,
                elevated,
                interrupted: &AtomicBool::new(false),
            };
            let ended = dispatch(&invocation, scripted, text, &mut session, &mut out);
            let exit = ended.unwrap_or_else(|failure| failure.exit);
            (exit.code(), String::from_utf8(out).unwrap())
        }

        fn unreached<T>() -> T {
            panic!("the service was reached")
        }

        #[test]
        fn wrong_use_ends_with_3_before_the_service_is_reached() {
            for args in [
                &["act", "3", "1", "--yes"][..],
                &["ignore", "3", "1", "--yes"],
                &["act", "3", "1", "--all"],
                &["undo", "5"],
                &["undo", "5", "--all", "--revision", "1"],
                &["dismiss", "3", "--folder"],
                &["ignore", "3"],
                &["ignore", "3", "0"],
                &["set", "observe-only"],
                &["set", "observe-only", "maybe"],
                &["set", "other", "on"],
                &["history", "1"],
                &["show"],
                &["show", "1", "2"],
                &["check", "--data", "x"],
                &["status", "--stop"],
            ] {
                let (code, _) = ran(args, true, unreached, unreached);
                assert_eq!(code, 3, "{args:?}");
            }
        }

        #[test]
        fn a_change_without_administrator_ends_with_2() {
            for args in [
                &["dismiss", "3"][..],
                &["set", "yara-rules", "on"],
                &["dismiss", "3", "--yes", "--revision", "7", "--json"],
            ] {
                let (code, _) = ran(args, false, unreached, unreached);
                assert_eq!(code, 2, "{args:?}");
            }
            // The commands of the installation: without touching this PC.
            assert_eq!(said(Err("no".to_owned()), false), 2);
            assert_eq!(said(Err("no".to_owned()), true), 1);
            assert_eq!(said(Ok(Vec::new()), true), 0);
        }

        #[test]
        fn json_and_watch_go_to_the_library_and_text_stays_here() {
            let mut fake = Fake::default();
            let (code, out) = ran(&["findings"], false, unreached, || Ok(&mut fake));
            assert_eq!((code, out.as_str()), (0, "findings: 0\n"));

            let mut fake = Fake::default();
            let mut fake = Some(&mut fake);
            let scripted = || fake.take().ok_or(LinkError::NotRunning);
            let (code, out) = ran(&["findings", "--json"], false, scripted, unreached);
            assert_eq!(code, 0, "{out}");
            assert!(out.contains(r#""command":"findings""#), "{out}");

            let gone = || Err(LinkError::NotRunning);
            let (code, _) = ran(&["watch"], false, gone, unreached);
            assert_eq!(code, 4);
            let text = || Err(LinkError::NotRunning.into());
            let (code, _) = ran(&["status"], false, unreached, text);
            assert_eq!(code, 4);
        }

        #[test]
        fn a_pipe_that_is_not_of_the_service_is_said_to_be_so() {
            let failure = client::text_failure(ClientError::NotTheService);
            assert_eq!(failure.exit.code(), 4);
            assert_eq!(failure.message, "the pipe does not belong to the service");
        }

        #[test]
        fn autostart_lines_stay_on_one_line() {
            assert_eq!(
                one_line("a\tb\r\nc\u{1b}[2J é \\"),
                "a\\tb\\r\\nc\\u{1b}[2J é \\"
            );
        }

        #[test]
        fn help_is_asked_of_every_command() {
            for (args, topic) in [
                (&["help"][..], None),
                (&["-h"], None),
                (&["--help"], None),
                (&["help", "record"], Some("record")),
                (&["check", "-h"], Some("check")),
                (&["record", "--help"], Some("record")),
                (&["autostarts", "-h"], Some("autostarts")),
                (&["evaluate", "-h"], Some("evaluate")),
                (&["run", "--help"], Some("run")),
                (&["service", "--help"], Some("service")),
                (&["uninstall", "-h"], Some("uninstall")),
                (&["scan", "x", "--help"], Some("scan")),
            ] {
                assert_eq!(parse_args(&s(args)), Ok(Command::Help(topic)), "{args:?}");
            }
        }

        #[test]
        fn scan_is_never_run_and_help_does_not_promise_it() {
            for args in [
                &["scan"][..],
                &["scan", "a.exe", "--json"],
                &["scan", "--x"],
            ] {
                assert_eq!(parse_args(&s(args)), Ok(Command::Scan), "{args:?}");
            }
            for (topic, said) in [(None, true), (Some("scan"), true), (Some("check"), false)] {
                let mut out = Vec::new();
                print_help(topic, &mut out).unwrap();
                let out = String::from_utf8(out).unwrap();
                assert_eq!(
                    out.ends_with(&format!("{SCAN_UNAVAILABLE}\n")),
                    said,
                    "{out}"
                );
            }
        }

        #[test]
        fn wrong_use_is_told_as_json_only_when_asked() {
            for (args, json) in [
                (&["frobnicate"][..], false),
                (&["record", "--json"], false),
                (&["status", "--stop"], false),
                (&["show", "--json"], true),
            ] {
                let error = parse_args(&s(args)).unwrap_err();
                assert_eq!(error.json, json, "{args:?}");
            }
        }

        #[test]
        fn parses_the_installation_commands() {
            let parsed = |args: &[&str]| parse_args(&s(args)).expect("valid");
            assert_eq!(parsed(&["service"]), Command::Service);
            assert_eq!(parsed(&["start"]), Command::Start);
            assert_eq!(parsed(&["stop"]), Command::Stop);
            assert_eq!(parsed(&["install"]), Command::Install { start: false });
            assert_eq!(
                parsed(&["install", "--start"]),
                Command::Install { start: true }
            );
            assert_eq!(
                parsed(&["uninstall"]),
                Command::Uninstall(Remove::default())
            );
            assert_eq!(
                parsed(&["uninstall", "--delete-data", "--delete-quarantine-too"]),
                Command::Uninstall(Remove {
                    data: true,
                    quarantine: true
                })
            );
            for invalid in [
                &["uninstall", "--delete-quarantine-too"][..],
                &["install", "--data", "x"],
                &["service", "--data", "x"],
                &["stop", "--start"],
            ] {
                assert!(parse_args(&s(invalid)).is_err(), "{invalid:?}");
            }
        }

        #[test]
        fn rejects_invalid_args() {
            assert!(parse_args(&s(&[])).is_err());
            assert!(parse_args(&s(&["run"])).is_err());
            assert!(parse_args(&s(&["run", "--data"])).is_err());
            assert!(parse_args(&s(&["status", "--data", "a"])).is_err());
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
    }
}
