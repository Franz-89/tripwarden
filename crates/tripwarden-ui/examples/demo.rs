//! Opens the window on an invented PC: `cargo run -p tripwarden-ui --example demo`.
//! It takes `--finding 41` too, and a second start goes to the first one, as in the program.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod samples;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use samples::{Demo, News};
    use tripwarden_ui::{
        Waker, Window,
        args::{self, Mode},
        instance,
    };

    let Some(Mode::Window(goal)) = args::parse(std::env::args_os().skip(1)) else {
        return Err("usage: demo [--finding <number>]".into());
    };
    let Some(_first) = instance::only_window(goal) else {
        println!("the first window shows it");
        return Ok(());
    };
    let waker = Waker::default();
    let demo = Demo::new(waker.clone());
    demo.later(std::time::Duration::from_millis(600), News::Read);
    let window = Window {
        title: "Tripwarden: prova".into(),
        placement: None,
        waker,
        goal,
    };
    let placement = window.run(Box::new(demo))?;
    println!("closed at {placement:?}");
    Ok(())
}
