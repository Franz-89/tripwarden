//! Opens the window on an invented PC: `cargo run -p tripwarden-ui --example demo`

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod samples;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use samples::{Demo, News};
    use tripwarden_ui::{Waker, Window};

    let waker = Waker::default();
    let demo = Demo::new(waker.clone());
    demo.later(std::time::Duration::from_millis(600), News::Read);
    let window = Window {
        title: "Tripwarden".into(),
        placement: None,
        waker,
    };
    let placement = window.run(Box::new(demo))?;
    println!("closed at {placement:?}");
    Ok(())
}
