//! Adds an icon beside the clock that goes through invented states:
//! `cargo build -p tripwarden-ui --examples` and then `tray_demo.exe`. A click opens the example
//! `demo` beside it.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{thread, time::Duration};
    use tripwarden_ui::{
        Tray, TrayDriver, TrayHandle, instance,
        view::{Alert, Context, Kind, Labels, Language, Model, Timestamp, Tone, TrayView},
    };

    const STEP: Duration = Duration::from_secs(6);

    fn view(state: Tone, says: &str) -> TrayView {
        TrayView {
            state,
            tooltip: format!("Tripwarden (prova): {says}"),
        }
    }

    struct Demo(TrayHandle);

    impl TrayDriver for Demo {
        fn check_now(&mut self) {
            println!("check now");
            self.0.show(view(Tone::Good, "controllo in corso"));
        }

        fn woken(&mut self) {}

        fn labels(&mut self) -> Labels {
            let nobody = Context {
                user_name: String::new(),
                computer_name: String::new(),
                now: Timestamp(0),
                utc_offset_minutes: 0,
                language: Language::Italian,
            };
            Model::new(Kind::Tray, nobody).labels()
        }
    }

    let Some(_first) = instance::only_tray() else {
        println!("there is already an icon");
        return Ok(());
    };
    let handle = TrayHandle::default();
    let changes = handle.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(STEP);
            changes.show(view(Tone::Good, "tutto funziona"));
            thread::sleep(STEP);
            changes.show(view(Tone::Attention, "c'è qualcosa da controllare"));
            thread::sleep(STEP);
            changes.show(view(Tone::Bad, "c'è un rischio alto da controllare"));
            changes.alert(Alert {
                finding: Some(41),
                title: "Prova di Tripwarden: rischio alto".into(),
                text: "Questa segnalazione è inventata. Un clic la apre nella finestra di prova."
                    .into(),
            });
            thread::sleep(STEP * 5);
            changes.show(view(Tone::Off, "il servizio è fermo"));
        }
    });
    let tray = Tray {
        view: view(Tone::Off, "collegamento al servizio"),
        handle: handle.clone(),
        program: std::env::current_exe()?.with_file_name("demo.exe"),
    };
    tray.run(Box::new(Demo(handle)))?;
    Ok(())
}
