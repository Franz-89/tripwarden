//! Asks the Defender of this PC about one file, without letting it act on the file.
//!
//! It runs `MpCmdRun.exe -Scan -ScanType 3 -File <file> -DisableRemediation`, which ignores the
//! exclusions and changes nothing. The exit code 2 means a threat, and also many failures, such
//! as a file that cannot be found: a threat is reported only when the output describes one.

#[cfg(windows)]
use std::io::{self, Read};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::mpsc;
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use tripwarden_core::Signature;
use tripwarden_core::event::WinPath;
#[cfg(windows)]
use windows_sys::Win32::Foundation::ERROR_VIRUS_INFECTED;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[cfg(windows)]
use crate::file_facts::{file_facts, map_signature};
use crate::winpath::canonical;
#[cfg(windows)]
use crate::winpath::{OpenError, open_local_file};

/// What Defender says about a file. `Unknown` is never treated as clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenderScan {
    Clean,
    Threat { name: String },
    Unknown { reason: String },
}

/// Longest time given to one scan.
#[cfg(windows)]
const LIMIT: Duration = Duration::from_secs(60);
/// Most output kept; a threat is described at its start.
#[cfg(windows)]
const MAX_OUTPUT_BYTES: u64 = 64 << 10;
/// Longest threat name accepted.
const MAX_NAME_CHARS: usize = 200;

/// Asks Defender about the file at `path`, a file on a disk of this PC named as it is. Blocks
/// for at most about 60 s.
#[cfg(windows)]
pub fn scan_file(path: &WinPath) -> DefenderScan {
    scan(path).unwrap_or_else(|reason| DefenderScan::Unknown { reason })
}

#[cfg(windows)]
fn scan(path: &WinPath) -> Result<DefenderScan, String> {
    if !accepted(path) {
        return Err("The path cannot be given to Defender as it is.".into());
    }
    match open_local_file(path) {
        Ok(_) => {}
        // The real-time protection refuses to open what it has found; asking still names it.
        Err(OpenError::System(error))
            if error.raw_os_error() == Some(ERROR_VIRUS_INFECTED as i32) => {}
        Err(OpenError::System(error)) => return Err(format!("The file cannot be opened: {error}")),
        Err(OpenError::NotAccepted(reason)) => return Err(reason.into()),
    }
    let program = program().ok_or("Defender's scan program was not found.")?;

    let mut scan = Command::new(program);
    scan.args(["-Scan", "-ScanType", "3", "-File"])
        // Always quoted; `accepted` leaves no character that could end the quotation early.
        .raw_arg(format!("\"{}\"", path.text))
        .arg("-DisableRemediation");
    let (code, output) = run(&mut scan, LIMIT)?;
    Ok(verdict(code, &String::from_utf8_lossy(&output)))
}

/// The exit code and output of `command`, which is killed when it has not ended after `limit`,
/// as when it waits for a file that another holds.
#[cfg(windows)]
fn run(command: &mut Command, limit: Duration) -> Result<(Option<i32>, Vec<u8>), String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    // This program inherits every inheritable handle: none of the sandbox's may be so meanwhile.
    let starting = crate::starting_programs();
    let spawned = command.spawn();
    drop(starting);
    let mut child =
        spawned.map_err(|error| format!("Defender's scan program cannot be started: {error}"))?;
    let output = child.stdout.take();
    let (sender, received) = mpsc::channel();
    let reader = thread::Builder::new().spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut output) = output {
            // What is beyond the cap is read and dropped, so that the program is not held.
            let _ = output
                .by_ref()
                .take(MAX_OUTPUT_BYTES)
                .read_to_end(&mut kept);
            let _ = io::copy(&mut output, &mut io::sink());
        }
        // Nobody listens after the time limit.
        let _ = sender.send(kept);
    });
    // The end of the output says that the program has finished.
    let output = reader.ok().and_then(|_| received.recv_timeout(limit).ok());
    // Ends it on every path; a program that has finished keeps its exit code.
    if output.is_none() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|error| error.to_string())?;
    let output = output.ok_or("Defender took too long.")?;
    Ok((status.code(), output))
}

/// The newest `MpCmdRun.exe` with a valid Microsoft signature.
#[cfg(windows)]
fn program() -> Option<PathBuf> {
    let folder = |variable, rest| Some(PathBuf::from(std::env::var_os(variable)?).join(rest));
    let mut candidates: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    if let Some(platform) = folder("ProgramData", r"Microsoft\Windows Defender\Platform")
        && let Ok(entries) = std::fs::read_dir(platform)
    {
        for entry in entries.flatten() {
            if let Some(version) = entry.file_name().to_str().and_then(version) {
                candidates.push((version, entry.path().join("MpCmdRun.exe")));
            }
        }
    }
    candidates.sort();
    let mut programs: Vec<PathBuf> = candidates.into_iter().map(|(_, path)| path).collect();
    // The last to be tried: the program that came with Windows.
    if let Some(installed) = folder("ProgramFiles", r"Windows Defender\MpCmdRun.exe") {
        programs.insert(0, installed);
    }
    programs.into_iter().rev().find(|program| {
        program.is_file()
            && map_signature(file_facts(program).signature) == Some(Signature::Microsoft)
    })
}

/// The numbers of a platform folder name such as `4.18.26110.10-0`.
fn version(name: &str) -> Option<Vec<u32>> {
    name.split(['.', '-'])
        .map(|part| part.parse().ok())
        .collect()
}

/// Whether `path` can be written between quotation marks and names, for any program, the file it
/// says: a full drive path that Windows would not rewrite, without wildcards.
fn accepted(path: &WinPath) -> bool {
    let text = path.text.as_str();
    let drive =
        matches!(text.as_bytes(), [letter, b':', b'\\', _, ..] if letter.is_ascii_alphabetic());
    !path.lossy
        && drive
        && !text.ends_with('\\')
        && !text.contains(|c: char| c.is_control() || "\"*?<>|".contains(c))
        && canonical(text) == text
}

fn verdict(code: Option<i32>, output: &str) -> DefenderScan {
    let unknown = |reason: &str| DefenderScan::Unknown {
        reason: reason.into(),
    };
    match (code, threat_name(output)) {
        (Some(0 | 2), Some(name)) => DefenderScan::Threat { name },
        (Some(0), None) => DefenderScan::Clean,
        (Some(2), None) => unknown("Defender reported a problem without naming a threat."),
        _ => unknown("Defender could not scan the file."),
    }
}

/// The name of the first threat described in the output. The words are translated, so only the
/// shape is looked at: a line of dashes with a title, then `label : name`, then the resources,
/// among them an indented `kind : where`.
fn threat_name(output: &str) -> Option<String> {
    let mut lines = output.lines();
    lines.find(|line| line.starts_with("-----") && line.contains(char::is_alphabetic))?;
    let first = lines.next()?;
    if first.starts_with(char::is_whitespace) {
        return None;
    }
    let (_, name) = first.split_once(" : ")?;
    lines
        .take_while(|line| !line.starts_with("-----"))
        .find(|line| line.starts_with(char::is_whitespace) && line.contains(" : "))?;
    let name: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The output for a threat, with the labels of an English or an Italian Windows.
    fn found(title: &str, labels: [&str; 4]) -> String {
        let [threat, resources, one, list] = labels;
        format!(
            "Scan starting...\r\nScan finished.\r\nScanning C:\\t\\a.com found 1 threats.\r\n\r\n\
             <==========================={list}==========================>\r\n\
             ----------------------------- {title} ------------------------------\r\n\
             {threat}                  : Virus:DOS/Invented_Test_Name\r\n\
             {resources}               : 1 {one}\r\n    \
             file                : C:\\t\\a.com\r\n\
             -------------------------------------------------------------------------------\r\n"
        )
    }

    fn threat() -> DefenderScan {
        DefenderScan::Threat {
            name: "Virus:DOS/Invented_Test_Name".into(),
        }
    }

    #[test]
    fn a_described_threat_is_reported_in_any_language() {
        let english = found(
            "Threat information",
            ["Threat", "Resources", "total", "LIST OF DETECTED THREATS"],
        );
        let italian = found(
            "Informazioni sulla minaccia",
            ["Minaccia", "Risorse", "in totale", "ELENCO DELLE MINACCE"],
        );
        for output in [english, italian] {
            assert_eq!(verdict(Some(2), &output), threat());
            assert_eq!(verdict(Some(0), &output), threat());
        }
    }

    #[test]
    fn exit_code_two_alone_is_not_a_threat() {
        for output in [
            "",
            "Scan starting...\r\nCmdTool: Failed with hr = 0x80508023. Check the log\r\n",
            "-----------------------------\r\nno colon here\r\n",
            "----- Title -----\r\nName : x\r\n",
        ] {
            assert!(
                matches!(verdict(Some(2), output), DefenderScan::Unknown { .. }),
                "{output}"
            );
        }
    }

    #[test]
    fn only_exit_code_zero_without_a_threat_is_clean() {
        let output = "Scan starting...\r\nScan finished.\r\nfound no threats.\r\n";
        assert_eq!(verdict(Some(0), output), DefenderScan::Clean);
        for code in [Some(1), Some(-2147024894), None] {
            assert!(matches!(
                verdict(code, output),
                DefenderScan::Unknown { .. }
            ));
        }
    }

    #[test]
    fn paths_that_cannot_be_quoted_or_would_name_another_file_are_refused() {
        assert!(accepted(&WinPath::new(r"C:\a b\x (1).exe")));
        for text in [
            r#"C:\a"b.exe"#,
            r"C:\a\",
            "C:\\a\nb.exe",
            r"C:\a.exe.",
            r"C:\a\..\b.exe",
            r"C:\*.exe",
            r"\\server\share\a.exe",
            r"\\?\C:\a.exe",
            "a.exe",
            "",
        ] {
            assert!(!accepted(&WinPath::new(text)), "{text}");
        }
        assert!(!accepted(&WinPath {
            text: r"C:\a.exe".into(),
            lossy: true,
        }));
    }

    /// `cmd` stands in for the scan program: it waits in the same way for a held file.
    #[cfg(windows)]
    #[test]
    fn a_program_that_waits_for_a_held_file_is_killed_at_the_limit() {
        use crate::winpath::oplock::{Oplock, held};

        let name = format!("tripwarden-scan-{}.txt", std::process::id());
        let file = std::env::temp_dir().join(name);
        std::fs::write(&file, "a harmless file of a test").expect("write");
        let mut command = Command::new("cmd");
        command
            .raw_arg(format!("/d /c type \"{}\"", file.display()))
            .creation_flags(CREATE_NO_WINDOW);
        let begun = std::time::Instant::now();
        let done = held(Oplock::file(&file), Duration::from_secs(15), || {
            run(&mut command, Duration::from_secs(2))
        });
        std::fs::remove_file(&file).expect("remove");
        assert_eq!(done, Err("Defender took too long.".into()));
        assert!(begun.elapsed() >= Duration::from_secs(2));
    }

    #[cfg(windows)]
    #[test]
    fn it_waits_to_start_while_another_program_is_being_created() {
        let guard = crate::starting_programs();
        let (sender, done) = mpsc::channel();
        let scan = thread::spawn(move || {
            let mut command = Command::new("cmd");
            command.args(["/d", "/c", "exit 0"]);
            sender.send(run(&mut command, Duration::from_secs(10))).ok();
        });
        assert!(done.recv_timeout(Duration::from_millis(500)).is_err());
        drop(guard);
        let (code, _) = done.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        assert_eq!(code, Some(0));
        scan.join().unwrap();
    }

    #[test]
    fn platform_folders_are_ordered_by_version() {
        let version = |name| version(name);
        assert!(version("4.18.26110.10-0") > version("4.18.26110.9-0"));
        assert!(version("4.18.26110.9-0") > version("4.18.9999.1-0"));
        assert_eq!(version("Temp"), None);
        assert_eq!(version("CurrentVersion"), None);
    }
}
