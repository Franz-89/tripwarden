//! `tripwarden-scan`: analyzes contents received on standard input, or compiles a rules file.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::panic;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use tripwarden_scan::{Compiled, End, Limits, Rules, analyze, compile, serve};

/// Largest rules file read, compiled or not.
const MAX_RULES_BYTES: u64 = 256 << 20;

const FAILURE: u8 = 1;
const BAD_INPUT: u8 = 2;
const ANALYSIS_FAILED: u8 = 3;
const USAGE: u8 = 64;

/// What `--compile` prints.
#[derive(Serialize)]
struct Summary<'a> {
    rules: usize,
    rejected: usize,
    messages: &'a [String],
}

fn main() -> ExitCode {
    // Before anything else can load a library by name.
    system_libraries_only();

    // A panic message can quote the data being handled, so only its location is printed.
    panic::set_hook(Box::new(|info| match info.location() {
        Some(location) => report(format_args!(
            "internal error at {}:{}",
            location.file(),
            location.line()
        )),
        None => report(format_args!("internal error")),
    }));

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = match args.as_slice() {
        [mode, rules] if mode == "--rules" => serve_with(Path::new(rules)),
        [mode, source, option, target] if mode == "--compile" && option == "--output" => {
            let done = if source == "-" && target == "-" {
                compile_stream()
            } else {
                compile_file(Path::new(source), Path::new(target))
            };
            match done {
                Ok(()) => 0,
                Err(message) => {
                    report(format_args!("{message}"));
                    FAILURE
                }
            }
        }
        _ => {
            report(format_args!(
                "usage: tripwarden-scan --rules <compiled rules>\n       \
                 tripwarden-scan --compile <rules.yar, or - for standard input> \
                 --output <compiled rules, or - for standard output when the rules come from \
                 standard input>"
            ));
            USAGE
        }
    };
    ExitCode::from(code)
}

/// Libraries loaded from now on are taken from System32 only, never from beside the program.
fn system_libraries_only() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
        };
        // SAFETY: only narrows where this process looks for libraries.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }
}

/// Writes a message to standard error. A closed stream is not a reason to fail.
fn report(message: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "tripwarden-scan: {message}");
}

fn serve_with(rules_file: &Path) -> u8 {
    let loaded = read_bounded(rules_file)
        .and_then(|bytes| Rules::load(&bytes).map_err(|error| error.to_string()));
    let rules = match loaded {
        Ok(rules) => rules,
        Err(message) => {
            report(format_args!("cannot load the rules: {message}"));
            return FAILURE;
        }
    };
    let end = serve(
        BufReader::new(io::stdin()),
        &mut io::stdout().lock(),
        move |path, content| analyze(&rules, path, content),
        Limits::default(),
    );
    match end {
        End::InputClosed | End::Idle => 0,
        End::OutputClosed => FAILURE,
        End::BadRequest(reason) => {
            report(format_args!("{reason}"));
            BAD_INPUT
        }
        End::Stalled => {
            report(format_args!("a request was not completed in time"));
            BAD_INPUT
        }
        End::Truncated => BAD_INPUT,
        End::AnalysisFailed => ANALYSIS_FAILED,
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| error.to_string())?;
    read_all(file)
}

fn read_all(source: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    source
        .take(MAX_RULES_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_RULES_BYTES {
        return Err("the rules are too large".into());
    }
    Ok(bytes)
}

/// Compiles the rules in `source`, or on standard input when it is `-`: downloaded rules never
/// have to be on the disk as text, where an antivirus would take them for malware.
fn compile_from(source: &Path) -> Result<Compiled, String> {
    let bytes = if source == Path::new("-") {
        read_all(io::stdin().lock())
    } else {
        read_bounded(source)
    }
    .map_err(|error| format!("cannot read the rules: {error}"))?;
    let text = String::from_utf8(bytes).map_err(|_| "the rules are not valid UTF-8")?;
    let compiled = compile([text.as_str()]);
    if compiled.rules.is_empty() {
        for message in &compiled.rejected {
            report(format_args!("{message}"));
        }
        return Err("no rule could be compiled".into());
    }
    Ok(compiled)
}

/// Compiles standard input to standard output: one line with the number of rules, then what
/// [`Rules::save`] writes, after loading it back as the analyzer will. Nothing touches the disk.
fn compile_stream() -> Result<(), String> {
    let compiled = compile_from(Path::new("-"))?;
    let mut bytes = Vec::new();
    compiled
        .rules
        .save(&mut bytes)
        .map_err(|error| format!("cannot write the compiled rules: {error}"))?;
    // Not held twice while they are loaded.
    drop(compiled);
    let count = Rules::load(&bytes)
        .map_err(|error| format!("the compiled rules do not load: {error}"))?
        .len();
    let mut output = io::stdout().lock();
    writeln!(output, "{count}")
        .and_then(|()| output.write_all(&bytes))
        .and_then(|()| output.flush())
        .map_err(|error| format!("cannot write the compiled rules: {error}"))
}

/// Compiles `source` into `target`, which is replaced only by a complete file.
fn compile_file(source: &Path, target: &Path) -> Result<(), String> {
    let compiled = compile_from(source)?;

    let mut temporary = target.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    write_rules(&compiled.rules, &temporary)
        .and_then(|()| fs::rename(&temporary, target))
        .map_err(|error| {
            // The file may not exist; the first error is the one to report.
            let _ = fs::remove_file(&temporary);
            format!("cannot write the compiled rules: {error}")
        })?;

    let summary = Summary {
        rules: compiled.rules.len(),
        rejected: compiled.rejected_count,
        messages: &compiled.rejected,
    };
    serde_json::to_string(&summary)
        .map_err(io::Error::other)
        .and_then(|line| writeln!(io::stdout(), "{line}"))
        .map_err(|error| format!("cannot write the summary: {error}"))
}

fn write_rules(rules: &Rules, path: &Path) -> io::Result<()> {
    let mut writer = BufWriter::new(File::create(path)?);
    rules.save(&mut writer)?;
    writer.into_inner()?.sync_all()
}
