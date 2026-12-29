//! The program on an invented PC, with a pretended service on a pipe of its own:
//! `cargo run -p tripwarden-ui --example live`. With `--tray` the icon, with `--pictures <folder>`
//! pictures of everything and no window. With `--service` only the service, until its input ends:
//! the lines `away`, `back` and `touch <finding>` make something happen.
//! `--pipe <name> <owner>` before the rest uses a service that is already there, and
//! `--decide <words>` is what the window starts. `--contrast <theme>` and `--dpi <number>`, before
//! the rest too, pretend high contrast and another screen; a second `--dpi` moves the window there
//! after two seconds.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
#[path = "../contrast/mod.rs"]
mod contrast;
#[cfg(windows)]
mod moves;
#[cfg(windows)]
mod pictures;
#[cfg(windows)]
#[path = "../png/mod.rs"]
mod png;
#[cfg(windows)]
#[path = "../pretended/mod.rs"]
mod pretended;

#[cfg(windows)]
fn main() -> Result<std::process::ExitCode, Box<dyn std::error::Error>> {
    windows_only::main()
}

#[cfg(windows)]
mod windows_only {
    use crate::{contrast, moves, pictures, pretended::Pretended};
    use std::{env, error::Error, path::Path, process::ExitCode};
    use tripwarden_ui::{
        Asker, Live, Service, Tray, TrayHandle, Waker, Window,
        args::Goal,
        decide::{self, End, Look},
        pretend,
        view::Decision,
    };

    type Done = Result<ExitCode, Box<dyn Error>>;

    pub fn main() -> Done {
        let given: Vec<String> = env::args().skip(1).collect();
        let mut words: Vec<&str> = given.iter().map(String::as_str).collect();
        let mut ours = None;
        let (name, owner) = if let ["--pipe", name, owner, ..] = words[..] {
            words.drain(..3);
            (name.to_owned(), owner.to_owned())
        } else {
            let started = ours.insert(Pretended::start()?);
            (started.name.clone(), started.owner.clone())
        };
        let service = Service::pretended(&name, &owner);
        let mut passed = vec!["--pipe".to_owned(), name, owner];
        let mut screen = None;
        while let ["--contrast" | "--dpi", value, ..] = words[..] {
            if words[0] == "--dpi" {
                let dpi = value.parse()?;
                match screen {
                    None => pretend::dpi(dpi),
                    Some(before) => moves::later(before, dpi),
                }
                screen.get_or_insert(dpi);
            } else {
                pretend::contrast(contrast::named(value).ok_or("no such theme")?);
            }
            passed.extend(words.drain(..2).map(str::to_owned));
        }
        match (words[..].split_first(), &ours) {
            (None, _) => window(service, &passed),
            (Some((&"--tray", [])), _) => tray(service),
            (Some((&"--service", [])), Some(_)) => serve(ours),
            (Some((&"--decide", words)), _) => decide(service, words),
            (Some((&"--pictures", [folder])), Some(pretended)) => {
                pictures::save(Path::new(folder), pretended)?;
                Ok(ExitCode::SUCCESS)
            }
            _ => Err("usage: live [--pipe <name> <owner>] [--contrast <theme>] [--dpi <number>] [--tray | --service | --pictures <folder> | --decide <words>]".into()),
        }
    }

    fn serve(ours: Option<Pretended>) -> Done {
        let mut service = ours.ok_or("no service")?;
        println!("{} {}", service.name, service.owner);
        for line in std::io::stdin().lines() {
            match line?.split_whitespace().collect::<Vec<_>>()[..] {
                ["away"] => service.go_away(),
                ["back"] => service.come_back()?,
                ["touch", finding] => service.pc().touch(finding.parse()?),
                _ => println!("away, back or touch <finding>"),
            }
        }
        Ok(ExitCode::SUCCESS)
    }

    fn window(service: Service, arguments: &[String]) -> Done {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let waker = Waker::default();
        let asker = Asker::example(env::current_exe()?, &arguments);
        let live = Live::window(service, waker.clone(), None, Some(asker))?;
        let window = Window {
            title: "Tripwarden: prova".into(),
            placement: None,
            waker,
            goal: Goal::Front,
        };
        window.run(Box::new(live))?;
        Ok(ExitCode::SUCCESS)
    }

    fn tray(service: Service) -> Done {
        let handle = TrayHandle::default();
        let live = Live::tray(service, handle.clone(), None)?;
        let tray = Tray {
            view: live.tray_view(),
            handle,
            program: env::current_exe()?,
        };
        tray.run(Box::new(live))?;
        Ok(ExitCode::SUCCESS)
    }

    fn decide(service: Service, words: &[&str]) -> Done {
        let words: Vec<String> = words.iter().map(|&word| word.into()).collect();
        let decision = Decision::from_args(&words).ok_or("not a decision")?;
        let end = decide::run(service, decision, Look::chosen())?;
        println!("{end:?}");
        Ok(match end {
            End::Done => ExitCode::SUCCESS,
            End::Cancelled => ExitCode::from(3),
            End::Failed => ExitCode::FAILURE,
        })
    }
}
