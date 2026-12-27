//! Permanent WMI event consumers in `root\subscription`, read through COM.

use tripwarden_core::{AutostartEntry, AutostartKind};

use super::quote;

/// The properties of one event consumer.
#[derive(Debug, Default)]
pub(super) struct Consumer {
    pub class: String,
    pub name: String,
    pub template: Option<String>,
    pub executable: Option<String>,
    pub script_file: Option<String>,
    pub script_text: Option<String>,
}

/// The entry for a consumer, without its target, and the command line that names its file.
pub(super) fn entry(consumer: &Consumer) -> (AutostartEntry, Option<String>) {
    let filled = |value: &Option<String>| value.clone().filter(|text| !text.trim().is_empty());
    let (command, program) = match consumer.class.as_str() {
        "CommandLineEventConsumer" => {
            let template = filled(&consumer.template);
            let executable = filled(&consumer.executable);
            let program = executable
                .as_deref()
                .map(quote)
                .or_else(|| template.clone());
            (template.or(executable).unwrap_or_default(), program)
        }
        "ActiveScriptEventConsumer" => {
            let file = filled(&consumer.script_file);
            let program = file.as_deref().map(quote);
            let command = file.or_else(|| filled(&consumer.script_text));
            (command.unwrap_or_default(), program)
        }
        class => (class.to_owned(), None),
    };
    let entry = AutostartEntry {
        kind: AutostartKind::WmiSubscription,
        location: format!(
            r#"root\subscription:{}.Name="{}""#,
            consumer.class, consumer.name
        ),
        name: consumer.name.clone(),
        command,
        target: None,
    };
    (entry, program)
}

#[cfg(windows)]
pub(super) use query::consumers;

#[cfg(windows)]
mod query {
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::Consumer;
    use crate::autostart::com::{Com, wmi_objects};

    /// The longest the whole query may take.
    const LIMIT: Duration = Duration::from_secs(10);

    /// Reads every consumer on a thread of its own, so that a stuck WMI service cannot hold
    /// the caller.
    pub(in crate::autostart) fn consumers() -> Result<Vec<Consumer>, String> {
        let deadline = Instant::now() + LIMIT;
        let (sender, receiver) = mpsc::channel();
        thread::Builder::new()
            .name("tripwarden-wmi".to_owned())
            .spawn(move || {
                let _ = sender.send(read(deadline));
            })
            .map_err(|err| format!("failed to spawn the WMI thread: {err}"))?;
        receiver
            .recv_timeout(LIMIT)
            .map_err(|_| "WMI did not answer in time".to_owned())?
    }

    fn read(deadline: Instant) -> Result<Vec<Consumer>, String> {
        let _com = Com::start();
        let mut consumers = Vec::new();
        wmi_objects(
            r"root\subscription",
            "SELECT * FROM __EventConsumer",
            deadline,
            |object| {
                consumers.push(Consumer {
                    class: object.text("__CLASS").unwrap_or_default(),
                    name: object.text("Name").unwrap_or_default(),
                    template: object.text("CommandLineTemplate"),
                    executable: object.text("ExecutablePath"),
                    script_file: object.text("ScriptFileName"),
                    script_text: object.text("ScriptText"),
                });
            },
        )?;
        Ok(consumers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn consumer(class: &str) -> Consumer {
        Consumer {
            class: class.to_owned(),
            name: "n".to_owned(),
            ..Consumer::default()
        }
    }

    #[test]
    fn a_command_line_consumer_runs_its_program_or_template() {
        let mut command = consumer("CommandLineEventConsumer");
        command.template = Some("a.exe -x".to_owned());
        let (entry, program) = entry(&command);
        assert_eq!(entry.kind, AutostartKind::WmiSubscription);
        assert_eq!(
            entry.location,
            r#"root\subscription:CommandLineEventConsumer.Name="n""#
        );
        assert_eq!(
            (entry.name.as_str(), entry.command.as_str()),
            ("n", "a.exe -x")
        );
        assert_eq!(program.as_deref(), Some("a.exe -x"));

        command.executable = Some(r"C:\a b\a.exe".to_owned());
        let (entry, program) = super::entry(&command);
        assert_eq!(entry.command, "a.exe -x");
        assert_eq!(program.as_deref(), Some("\"C:\\a b\\a.exe\""));
    }

    #[test]
    fn a_script_consumer_runs_its_file_or_text() {
        let mut script = consumer("ActiveScriptEventConsumer");
        script.script_text = Some("x = 1".to_owned());
        let (found, program) = entry(&script);
        assert_eq!((found.command.as_str(), program), ("x = 1", None));
        script.script_file = Some(r"C:\s.vbs".to_owned());
        let (found, program) = entry(&script);
        assert_eq!(found.command, r"C:\s.vbs");
        assert_eq!(program.as_deref(), Some("\"C:\\s.vbs\""));
    }

    #[test]
    fn other_consumers_have_no_file() {
        let (found, program) = entry(&consumer("NTEventLogEventConsumer"));
        assert_eq!(found.command, "NTEventLogEventConsumer");
        assert_eq!((found.target, program), (None, None));
    }
}
