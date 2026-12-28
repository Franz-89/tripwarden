//! Drives the program through its command line, standard input and standard output.

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const PROGRAM: &str = env!("CARGO_BIN_EXE_tripwarden-scan");
const DEADLINE: Duration = Duration::from_secs(60);

const RULES: &str = r#"
rule marker { meta: score = 80 strings: $a = "inert.invalid" condition: $a }
rule empty_content { condition: filesize == 0 }
rule broken { condition: nope }
"#;

struct Output {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

impl Output {
    fn answers(&self) -> Vec<Value> {
        self.stdout
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect()
    }
}

fn spawn(args: &[&OsStr]) -> Child {
    Command::new(PROGRAM)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Waits for the program, and kills it past the deadline.
fn wait(child: &mut Child) -> ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if started.elapsed() > DEADLINE {
            child.kill().unwrap();
            panic!("the program did not end");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Runs the program with `input` on standard input.
fn run(args: &[&OsStr], input: Vec<u8>) -> Output {
    let mut child = spawn(args);
    let mut stdin = child.stdin.take().unwrap();
    // The program may stop reading before the end of the input.
    let writer = thread::spawn(move || stdin.write_all(&input));
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let stdout = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    let stderr = thread::spawn(move || {
        let mut text = String::new();
        stderr.read_to_string(&mut text).map(|_| text)
    });
    let status = wait(&mut child);
    let _ = writer.join().unwrap();
    Output {
        code: status.code(),
        stdout: stdout.join().unwrap().unwrap(),
        stderr: stderr.join().unwrap().unwrap(),
    }
}

/// A directory of its own for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "scan-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn compile(&self, source: &[u8]) -> Output {
        fs::write(self.file("rules.yar"), source).unwrap();
        run(
            &[
                "--compile".as_ref(),
                self.file("rules.yar").as_os_str(),
                "--output".as_ref(),
                self.file("rules.bin").as_os_str(),
            ],
            Vec::new(),
        )
    }

    fn scan(&self, input: Vec<u8>) -> Output {
        run(
            &["--rules".as_ref(), self.file("rules.bin").as_os_str()],
            input,
        )
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn prepared() -> Dir {
    let dir = Dir::new();
    assert_eq!(dir.compile(RULES.as_bytes()).code, Some(0));
    dir
}

fn request(id: u64, path: &str, content: &[u8]) -> Vec<u8> {
    let mut bytes = json!({"id": id, "path": path, "size": content.len()})
        .to_string()
        .into_bytes();
    bytes.push(b'\n');
    bytes.extend_from_slice(content);
    bytes
}

fn matched(answer: &Value) -> Vec<&str> {
    assert_eq!(answer["analysis"]["outcome"]["status"], "completed");
    answer["analysis"]["outcome"]["yara"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|found| found["rule"].as_str().unwrap())
        .collect()
}

#[test]
fn compiling_reports_the_rules_kept_and_rejected() {
    let dir = Dir::new();
    let output = dir.compile(RULES.as_bytes());
    assert_eq!(output.code, Some(0), "{}", output.stderr);
    let summary = &output.answers()[0];
    assert_eq!(summary["rules"], 2);
    assert_eq!(summary["rejected"], 1);
    assert!(summary["messages"][0].as_str().unwrap().contains("nope"));
    assert!(!dir.file("rules.bin.tmp").exists());
}

#[test]
fn rules_can_come_from_standard_input() {
    let dir = Dir::new();
    let target = dir.file("rules.bin");
    let args: [&OsStr; 4] = [
        "--compile".as_ref(),
        "-".as_ref(),
        "--output".as_ref(),
        target.as_os_str(),
    ];
    let output = run(&args, RULES.as_bytes().to_vec());
    assert_eq!(output.code, Some(0), "{}", output.stderr);
    assert_eq!(output.answers()[0]["rules"], 2);
    let output = dir.scan(request(1, "a", b"inert.invalid"));
    assert_eq!(matched(&output.answers()[0]), ["marker"]);
}

#[test]
fn rules_compiled_to_standard_output_are_counted_and_load() {
    let dir = Dir::new();
    let args: [&OsStr; 4] = [
        "--compile".as_ref(),
        "-".as_ref(),
        "--output".as_ref(),
        "-".as_ref(),
    ];
    let output = run(&args, RULES.as_bytes().to_vec());
    assert_eq!(output.code, Some(0), "{}", output.stderr);
    let end = output
        .stdout
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap();
    assert_eq!(&output.stdout[..end], b"2");
    let compiled = &output.stdout[end + 1..];
    let rules = tripwarden_scan::Rules::load(compiled).unwrap();
    assert_eq!(rules.len(), 2);
    assert!(compiled.starts_with(b"TWRULES\0"));
    fs::write(dir.file("rules.bin"), compiled).unwrap();
    let output = dir.scan(request(1, "a", b"inert.invalid"));
    assert_eq!(matched(&output.answers()[0]), ["marker"]);

    let output = run(&args, b"rule broken { condition: nope }".to_vec());
    assert_eq!(output.code, Some(1));
    assert!(output.stdout.is_empty());
}

#[test]
fn failed_compilation_leaves_the_previous_rules() {
    let dir = prepared();
    let previous = fs::read(dir.file("rules.bin")).unwrap();
    for source in [
        b"rule broken { condition: nope }".as_slice(),
        b"",
        b"rule a { condition: true } // \xff",
    ] {
        let output = dir.compile(source);
        assert_eq!(output.code, Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
        assert_eq!(fs::read(dir.file("rules.bin")).unwrap(), previous);
        assert!(!dir.file("rules.bin.tmp").exists());
    }
}

#[test]
fn temporary_file_is_removed_when_the_target_cannot_be_replaced() {
    let dir = Dir::new();
    fs::create_dir(dir.file("rules.bin")).unwrap();
    let output = dir.compile(RULES.as_bytes());
    assert_eq!(output.code, Some(1));
    assert!(!dir.file("rules.bin.tmp").exists());
}

#[test]
fn requests_are_answered_in_order() {
    let dir = prepared();
    let binary = b"\0\n{\"id\":9,\"path\":\"x\",\"size\":0}\n\xff inert.invalid";
    let paths = [
        r"C:\Utenti\Zoë\Документы\安全.exe",
        r#"C:\a "quoted" name\f.dll"#,
        r"C:\plain.txt",
    ];
    let ids = [1, 2, u64::MAX];
    let mut input = request(ids[0], paths[0], b"");
    input.extend(request(ids[1], paths[1], binary));
    input.extend(request(ids[2], paths[2], b"nothing to see\n"));
    let output = dir.scan(input);
    assert_eq!(output.code, Some(0), "{}", output.stderr);
    assert!(output.stderr.is_empty());

    let answers = output.answers();
    assert_eq!(answers.len(), 3);
    for (answer, (id, path)) in answers.iter().zip(ids.into_iter().zip(paths)) {
        assert_eq!(answer["id"], id);
        assert_eq!(answer["analysis"]["path"], json!({"text": path}));
    }
    assert_eq!(matched(&answers[0]), ["empty_content"]);
    assert_eq!(matched(&answers[1]), ["marker"]);
    assert_eq!(matched(&answers[2]), Vec::<&str>::new());
}

#[test]
fn content_over_the_limit_does_not_stop_the_next_request() {
    let dir = prepared();
    let size = (64 << 20) + 1;
    let mut input = format!("{{\"id\":1,\"path\":\"big\",\"size\":{size}}}\n").into_bytes();
    input.resize(input.len() + size, b'x');
    input.extend(request(2, "small", b"inert.invalid"));
    let output = dir.scan(input);
    assert_eq!(output.code, Some(0), "{}", output.stderr);
    let answers = output.answers();
    assert_eq!(answers[0]["analysis"]["outcome"]["status"], "not_analyzed");
    assert!(answers[0]["analysis"].get("sha256").is_none());
    assert_eq!(matched(&answers[1]), ["marker"]);
}

#[test]
fn shorter_content_is_answered_with_an_error() {
    let dir = prepared();
    for size in [10, 1 << 40, u64::MAX] {
        let input = format!("{{\"id\":3,\"path\":\"a\",\"size\":{size}}}\nabc").into_bytes();
        let output = dir.scan(input);
        assert_eq!(output.code, Some(2), "size {size}");
        let answers = output.answers();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0]["id"], 3);
        assert!(answers[0]["error"].is_string());
    }
}

#[test]
fn invalid_requests_end_the_program_without_an_answer() {
    let dir = prepared();
    let long = format!(
        "{{\"id\":1,\"path\":\"{}\",\"size\":0}}\n",
        "p".repeat(1 << 20)
    );
    let cases: &[&[u8]] = &[
        b"\n",
        b"SECRET\n",
        b"{\"id\":1\n",
        b"[1,\"SECRET\",0]\n",
        b"{\"id\":1,\"path\":\"SECRET\",\"size\":-1}\n",
        b"{\"id\":1,\"path\":\"SECRET\",\"size\":1.5}\n",
        b"{\"id\":1,\"path\":\"SECRET\",\"size\":1e30}\n",
        b"{\"id\":1,\"path\":\"SECRET\",\"size\":18446744073709551616}\n",
        b"{\"id\":-1,\"path\":\"SECRET\",\"size\":0}\n",
        b"{\"id\":1,\"path\":\"SECRET\",\"size\":0,\"SECRET\":1}\n",
        b"{\"id\":1,\"id\":2,\"path\":\"SECRET\",\"size\":0}\n",
        b"{\"id\":1,\"path\":\"SECRET\"}\n",
        b"{\"id\":1,\"path\":\"SECRET\",\"size\":0} {}\n",
        b"{\"id\":1,\"path\":\"\xff\",\"size\":0}\n",
        b"{\"id\":1,\"path\":\"SECRET\",\"size\":0}",
        long.as_bytes(),
    ];
    for (case, input) in cases.iter().enumerate() {
        let output = dir.scan(input.to_vec());
        assert_eq!(output.code, Some(2), "case {case}");
        assert!(output.stdout.is_empty(), "case {case}");
        assert!(!output.stderr.is_empty(), "case {case}");
        assert!(!output.stderr.contains("SECRET"), "case {case}");
    }
}

#[test]
fn longest_request_line_is_accepted() {
    let dir = prepared();
    let frame = "{\"id\":1,\"path\":\"\",\"size\":0}".len();
    let path = "p".repeat((1 << 20) - frame);
    let output = dir.scan(request(1, &path, b""));
    assert_eq!(output.code, Some(0), "{}", output.stderr);
    assert_eq!(output.answers().len(), 1);
}

#[test]
fn missing_or_damaged_rules_stop_before_any_request() {
    let dir = prepared();
    let mut damaged = fs::read(dir.file("rules.bin")).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    for content in [Some(damaged), Some(b"not rules".to_vec()), None] {
        match content {
            Some(content) => fs::write(dir.file("rules.bin"), content).unwrap(),
            None => fs::remove_file(dir.file("rules.bin")).unwrap(),
        }
        let output = dir.scan(request(1, "a", b"x"));
        assert_eq!(output.code, Some(1));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn closed_output_ends_quietly() {
    let dir = prepared();
    let mut child = spawn(&["--rules".as_ref(), dir.file("rules.bin").as_os_str()]);
    drop(child.stdout.take());
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&request(1, "a", b"x")).unwrap();
    assert_eq!(wait(&mut child).code(), Some(1));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(stderr, "");
}

#[test]
fn unknown_arguments_print_the_usage() {
    for args in [
        &[][..],
        &["--rules"],
        &["--compile", "a"],
        &["--compile", "a", "--out", "b"],
        &["--rules", "a", "b"],
        &["--help"],
    ] {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let output = run(&args, Vec::new());
        assert_eq!(output.code, Some(64));
        assert!(output.stderr.contains("usage:"));
    }
}
