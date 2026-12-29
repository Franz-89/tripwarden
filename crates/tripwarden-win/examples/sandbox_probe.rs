//! A harmless program that the tests of the sandbox and of the analyzer run inside it.
//!
//! `sandbox_probe <action> [value]` tries one thing and prints whether it could.
//! `sandbox_probe --rules <file>` plays the analysis program: the stem of the requested path
//! chooses how it answers, or misbehaves. `sandbox_probe --compile ...` plays the compiler: the
//! name under which it runs chooses how.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    probe::run()
}

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod probe {
    use std::io::{self, BufRead, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::panic;
    use std::process::{Command, ExitCode};
    use std::thread;
    use std::time::Duration;

    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use windows_sys::Win32::Storage::FileSystem::WriteFile;

    const FOREVER: Duration = Duration::from_secs(600);

    pub fn run() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let value = args.get(1).map_or("", String::as_str);
        match args.first().map_or("", String::as_str) {
            "--rules" => return serve(value),
            "--compile" => return compile(),
            "connect" => connect(value),
            "read" => say(std::fs::read(value).map(|bytes| bytes.len())),
            "create" => say(std::fs::write("tripwarden-probe.txt", b"x")),
            "spawn" => say(Command::new(value).args(["/c", "exit"]).status()),
            "allocate" => allocate(value.parse().unwrap_or(0)),
            "environment" => {
                for (name, _) in std::env::vars_os() {
                    println!("{}", name.to_string_lossy());
                }
            }
            "write-handle" => write_handle(value.parse().unwrap_or(0)),
            "wait" => {
                println!("ready");
                thread::sleep(FOREVER);
            }
            _ => return ExitCode::from(64),
        }
        ExitCode::SUCCESS
    }

    fn say<T>(result: io::Result<T>) {
        match result {
            Ok(_) => println!("done"),
            Err(error) => println!("refused {:?}", error.kind()),
        }
    }

    fn connect(address: &str) {
        let Ok(address) = address.parse::<SocketAddr>() else {
            return;
        };
        // In the less privileged container not even the network library starts, and the
        // standard library panics on that.
        let connected =
            panic::catch_unwind(|| TcpStream::connect_timeout(&address, Duration::from_secs(5)));
        match connected {
            Ok(result) => say(result),
            Err(_) => println!("refused NoNetwork"),
        }
    }

    /// Takes `megabytes` of memory and writes to all of it.
    fn allocate(megabytes: usize) {
        let mut memory: Vec<u8> = Vec::new();
        if memory.try_reserve_exact(megabytes << 20).is_err() {
            println!("refused");
            return;
        }
        memory.resize(megabytes << 20, 1);
        println!("done {}", memory.iter().step_by(4096).count());
    }

    fn write_handle(value: usize) {
        let mut written = 0;
        // SAFETY: an arbitrary handle value is only given to the system, which checks it; the
        // buffer is as long as stated.
        let done = unsafe {
            WriteFile(
                value as _,
                b"leak".as_ptr(),
                4,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        println!("{}", if done == 0 { "refused" } else { "done" });
    }

    fn compile() -> ExitCode {
        let program = std::env::current_exe().unwrap_or_default();
        let behaviour = program.file_stem().and_then(|stem| stem.to_str());
        let behaviour = behaviour.unwrap_or_default();
        if behaviour == "silent" {
            thread::sleep(FOREVER);
        }
        let mut rules = Vec::new();
        if io::stdin().lock().read_to_end(&mut rules).is_err() {
            return ExitCode::FAILURE;
        }
        let mut output = io::stdout().lock();
        let answer: &[u8] = match behaviour {
            "echo" => b"1234\n",
            "lingers" | "fails" => b"1\nabc",
            "long-number" => b"000000000000000000001\nabc",
            "no-newline" => b"12",
            "words" => b"many\nabc",
            "none" => b"0\nabc",
            "endless" => b"1\n",
            _ => b"",
        };
        let mut sent = output.write_all(answer);
        match behaviour {
            "echo" => sent = sent.and_then(|()| output.write_all(&rules)),
            "endless" => {
                while sent.is_ok() {
                    sent = output.write_all(&[b'x'; 65536]);
                }
            }
            _ => {}
        }
        if sent.and_then(|()| output.flush()).is_err() || behaviour == "fails" {
            return ExitCode::FAILURE;
        }
        if behaviour == "lingers" {
            thread::sleep(FOREVER);
        }
        ExitCode::SUCCESS
    }

    fn serve(rules: &str) -> ExitCode {
        let Ok(mode) = std::fs::read_to_string(rules) else {
            return ExitCode::FAILURE;
        };
        if mode.trim() == "damaged" {
            return ExitCode::FAILURE;
        }
        let mut input = io::stdin().lock();
        let mut output = io::stdout().lock();
        let mut served = 0;
        loop {
            let mut line = String::new();
            if input.read_line(&mut line).unwrap_or(0) == 0 {
                return ExitCode::SUCCESS;
            }
            let Ok(request) = serde_json::from_str::<Value>(&line) else {
                return ExitCode::from(2);
            };
            let path = request["path"].as_str().unwrap_or("").to_owned();
            let id = request["id"].as_u64().unwrap_or(0);
            let size = request["size"].as_u64().unwrap_or(0);
            let name = path.rsplit('\\').next().unwrap_or("");
            let behaviour = name.split('.').next().unwrap_or("");
            // As one that ends for want of work just when a file is sent to it.
            if behaviour == "ending" && served > 0 {
                return ExitCode::SUCCESS;
            }
            served += 1;
            match behaviour {
                "never-read" => thread::sleep(FOREVER),
                "crash" => {
                    let mut half = (&mut input).take(size / 2);
                    let _ = io::copy(&mut half, &mut io::sink());
                    // The status of an access violation, without the report Windows would make.
                    std::process::exit(0xC000_0005_u32 as i32);
                }
                "flood" => loop {
                    if output.write_all(&[b'x'; 65536]).is_err() {
                        return ExitCode::FAILURE;
                    }
                },
                _ => {}
            }
            let mut content = Vec::new();
            if (&mut input).take(size).read_to_end(&mut content).is_err() {
                return ExitCode::FAILURE;
            }
            if behaviour == "no-answer" {
                thread::sleep(FOREVER);
            }
            let digest = match behaviour {
                "wrong-hash" => "0".repeat(64),
                _ => Sha256::digest(&content)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            };
            let weight = if behaviour == "strong" {
                "strong"
            } else {
                "medium"
            };
            let found = json!([{"rule": format!("pid_{}", std::process::id()), "weight": weight}]);
            let mut answer = json!({
                "id": if behaviour == "wrong-id" { id + 1 } else { id },
                "analysis": {
                    "path": {"text": "C:\\somewhere\\else"},
                    "sha256": digest,
                    "outcome": {"status": "completed", "yara": found},
                },
            });
            if behaviour == "gave-up" {
                answer["analysis"]["outcome"] =
                    json!({"status": "not_analyzed", "reason": "The analysis took too long."});
            }
            let mut answer = match behaviour {
                "not-json" => "done\n".to_owned(),
                _ => format!("{answer}\n"),
            };
            if behaviour == "extra" {
                answer.push_str("more\n");
            }
            if output.write_all(answer.as_bytes()).is_err() || output.flush().is_err() {
                return ExitCode::FAILURE;
            }
            if behaviour == "once" {
                return ExitCode::SUCCESS;
            }
        }
    }
}
