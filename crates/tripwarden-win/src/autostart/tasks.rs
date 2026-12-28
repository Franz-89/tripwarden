//! Scheduled tasks, read from their XML files.

#[cfg(windows)]
use std::collections::BTreeMap;
#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::io::Read;
#[cfg(windows)]
use std::path::Path;

use quick_xml::Reader;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use tripwarden_core::{AutostartEntry, AutostartKind};

#[cfg(windows)]
use super::{Inventory, Variables};
#[cfg(windows)]
use crate::changes::under;
#[cfg(windows)]
use crate::winpath::patience::{self, Scan};

/// One entry per action of the task `name`; none when `xml` is not a task definition.
pub fn parse_task(name: &str, xml: &str) -> Vec<AutostartEntry> {
    actions(name, xml)
        .unwrap_or_default()
        .into_iter()
        .map(|action| action.entry)
        .collect()
}

/// One action of a task.
pub(crate) struct Action {
    /// The entry, without its target.
    pub entry: AutostartEntry,
    /// The command line naming only the program, `None` for a COM action.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub program: Option<String>,
}

/// The actions of a task, or why `xml` could not be read.
pub(crate) fn actions(name: &str, xml: &str) -> Result<Vec<Action>, String> {
    let mut reader = Reader::from_str(xml);
    let mut open: Vec<String> = Vec::new();
    let mut rooted = false;
    let mut fields = Fields::default();
    let mut actions = Vec::new();
    loop {
        match reader.read_event().map_err(|err| err.to_string())? {
            Event::Start(tag) => {
                let tag = tag.local_name().as_ref().to_owned();
                if open.is_empty() {
                    if rooted || tag != "Task" {
                        return Err("not a task definition".to_owned());
                    }
                    rooted = true;
                }
                open.push(tag);
            }
            Event::End(_) => {
                if in_actions(&open) && open.len() == 3 {
                    let done = std::mem::take(&mut fields);
                    actions.extend(done.action(name, &open[2]));
                }
                open.pop();
            }
            Event::Text(text) => fields.append(&open, &text),
            Event::CData(text) => fields.append(&open, &text),
            Event::GeneralRef(reference) => {
                let mut buffer = [0; 4];
                let text = match reference
                    .resolve_char_ref()
                    .map_err(|err| err.to_string())?
                {
                    Some(c) => &*c.encode_utf8(&mut buffer),
                    None => resolve_predefined_entity(&reference)
                        .ok_or_else(|| "unknown entity".to_owned())?,
                };
                fields.append(&open, text);
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !rooted || !open.is_empty() {
        return Err("incomplete task definition".to_owned());
    }
    Ok(actions)
}

fn in_actions(open: &[String]) -> bool {
    open.len() >= 3 && open[1] == "Actions"
}

/// The text of the elements of one action.
#[derive(Default)]
struct Fields {
    command: String,
    arguments: String,
    class: String,
}

impl Fields {
    fn append(&mut self, open: &[String], text: &str) {
        if !in_actions(open) || open.len() != 4 {
            return;
        }
        match (open[2].as_str(), open[3].as_str()) {
            ("Exec", "Command") => self.command.push_str(text),
            ("Exec", "Arguments") => self.arguments.push_str(text),
            ("ComHandler", "ClassId") => self.class.push_str(text),
            _ => {}
        }
    }

    fn action(&self, name: &str, element: &str) -> Option<Action> {
        let (command, program) = match element {
            "Exec" => {
                let program = self.command.trim();
                if program.is_empty() {
                    return None;
                }
                // The element holds only the program: quotes keep its spaces apart from
                // the arguments.
                let program = if program.contains(char::is_whitespace) && !program.starts_with('"')
                {
                    format!("\"{program}\"")
                } else {
                    program.to_owned()
                };
                let command = match self.arguments.trim() {
                    "" => program.clone(),
                    arguments => format!("{program} {arguments}"),
                };
                (command, Some(program))
            }
            "ComHandler" => (format!("COM {}", self.class.trim()), None),
            _ => return None,
        };
        Some(Action {
            entry: AutostartEntry {
                kind: AutostartKind::ScheduledTask,
                location: name.to_owned(),
                name: name.to_owned(),
                command,
                target: None,
            },
            program,
        })
    }
}

/// Largest task file read; Windows writes a few kilobytes.
#[cfg(windows)]
const MAX_TASK_BYTES: u64 = 1024 * 1024;
/// Deepest task folder followed.
#[cfg(windows)]
const MAX_DEPTH: usize = 32;

/// Adds the actions of every task file under `folder`, which is the task folder `name`.
/// Links are not followed.
#[cfg(windows)]
pub(super) fn read_folder(folder: &Path, name: &str, env: &Variables, found: &mut Inventory) {
    walk(folder, name, env, &mut Scan::default(), found);
}

#[cfg(windows)]
fn walk(folder: &Path, name: &str, env: &Variables, scan: &mut Scan, found: &mut Inventory) {
    let location = if name.is_empty() { r"\" } else { name };
    patience::new_file();
    let entries = match patience::bounded(|| std::fs::read_dir(folder)) {
        Ok(entries) => entries,
        Err(err) => return found.fail(location, err.to_string()),
    };
    for entry in entries {
        let entry = entry.and_then(|entry| Ok((entry.file_type()?, entry)));
        let (kind, entry) = match entry {
            Ok(entry) => entry,
            Err(err) => {
                found.fail(location, err.to_string());
                continue;
            }
        };
        let task = format!(r"{name}\{}", entry.file_name().to_string_lossy());
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            if task.matches('\\').count() < MAX_DEPTH {
                walk(&entry.path(), &task, env, scan, found);
            } else {
                found.fail(&task, "folder too deep".to_owned());
            }
        } else {
            read_in(scan, &entry.path(), &task, env, found);
        }
    }
}

/// Reads again what is named in `changed`, as paths relative to the task folder `root`, each
/// with whether it appeared, disappeared or was renamed. Returns the names that were read,
/// which may be tasks or whole folders of them.
#[cfg(windows)]
pub(super) fn read_changed(
    root: &Path,
    changed: &BTreeMap<String, bool>,
    env: &Variables,
    found: &mut Inventory,
) -> Vec<String> {
    let mut read: Vec<String> = Vec::new();
    let mut scan = Scan::default();
    for (relative, &structural) in changed {
        let name = format!(r"\{relative}");
        if read.iter().any(|folder| under(&name, folder)) {
            continue;
        }
        let path = root.join(relative);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_symlink() => continue,
            // A folder also changes when a file in it does, which is named on its own.
            Ok(meta) if meta.is_dir() && !structural => continue,
            Ok(meta) if meta.is_dir() => walk(&path, &name, env, &mut scan, found),
            Ok(_) => read_in(&mut scan, &path, &name, env, found),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => found.fail(&name, err.to_string()),
        }
        read.push(name);
    }
    read
}

/// One task of a scan: a user can hold up the file of a task of theirs.
#[cfg(windows)]
fn read_in(scan: &mut Scan, path: &Path, name: &str, env: &Variables, found: &mut Inventory) {
    if scan.spent() {
        return found.fail(name, "not read: other task files are held up".to_owned());
    }
    scan.file(|| read_task(path, name, env, found));
}

#[cfg(windows)]
pub(crate) fn read_task(path: &Path, name: &str, env: &Variables, found: &mut Inventory) {
    let mut bytes = Vec::new();
    let read = patience::bounded(|| File::open(path))
        .and_then(|file| file.take(MAX_TASK_BYTES + 1).read_to_end(&mut bytes));
    if let Err(err) = read {
        return found.fail(name, err.to_string());
    }
    if bytes.len() as u64 > MAX_TASK_BYTES {
        return found.fail(name, "task file too large".to_owned());
    }
    match actions(name, &decode(&bytes)) {
        Ok(actions) => {
            for Action { mut entry, program } in actions {
                entry.target = program.and_then(|program| env.target(&program));
                found.push(entry);
            }
        }
        // The reason can quote the file.
        Err(_) => found.fail(name, "invalid task definition".to_owned()),
    }
}

/// The text of a task file: UTF-16 with a byte order mark, as Windows writes it, or UTF-8.
#[cfg(any(windows, test))]
pub(crate) fn decode(bytes: &[u8]) -> String {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|&b| unit(b)).collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(actions: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
             <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
             <RegistrationInfo><Description>&lt;Command&gt;</Description></RegistrationInfo>\r\n\
             <Actions Context=\"Author\">{actions}</Actions>\r\n</Task>"
        )
    }

    fn commands(xml: &str) -> Vec<String> {
        parse_task(r"\T", xml)
            .into_iter()
            .map(|e| e.command)
            .collect()
    }

    #[test]
    fn reads_utf16_with_a_byte_order_mark() {
        let xml = task("<Exec><Command>C:\\a.exe</Command></Exec>");
        let bytes: Vec<u8> = std::iter::once(0xFEFFu16)
            .chain(xml.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode(&bytes), xml);
        assert_eq!(decode("\u{FEFF}<a/>".as_bytes()), "<a/>");
        assert_eq!(commands(&decode(&bytes)), [r"C:\a.exe"]);
    }

    #[test]
    fn every_action_is_an_entry_with_its_arguments() {
        let xml = task(
            "<Exec><Command>C:\\Program Files\\a.exe</Command>\
             <Arguments>-x \"y\" &amp; &#122;<![CDATA[<&>]]></Arguments></Exec>\
             <!-- <Exec><Command>no</Command></Exec> -->\
             <SendEmail/>\
             <Exec><Command>\"C:\\b b.exe\"</Command><WorkingDirectory>C:\\</WorkingDirectory></Exec>",
        );
        assert_eq!(
            parse_task(r"\Folder\T", &xml)[0],
            AutostartEntry {
                kind: AutostartKind::ScheduledTask,
                location: r"\Folder\T".to_owned(),
                name: r"\Folder\T".to_owned(),
                command: "\"C:\\Program Files\\a.exe\" -x \"y\" & z<&>".to_owned(),
                target: None,
            }
        );
        assert_eq!(commands(&xml).len(), 2);
        assert_eq!(commands(&xml)[1], "\"C:\\b b.exe\"");
    }

    #[test]
    fn a_com_action_has_its_class_and_no_file() {
        let xml = "<t:Task xmlns:t='urn:x'><t:Actions><t:ComHandler>\
                   <t:ClassId>{01234567-89AB-CDEF-0123-456789ABCDEF}</t:ClassId><t:Data>x</t:Data>\
                   </t:ComHandler></t:Actions></t:Task>";
        let entries = parse_task(r"\T", xml);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].command,
            "COM {01234567-89AB-CDEF-0123-456789ABCDEF}"
        );
        assert_eq!(entries[0].target, None);
    }

    #[test]
    fn invalid_xml_gives_no_entries() {
        let good = task("<Exec><Command>a</Command></Exec>");
        for bad in [
            "",
            "not xml",
            "<Task>",
            "<Task><Actions></Task></Actions>",
            "<Other><Actions><Exec><Command>a</Command></Exec></Actions></Other>",
            &good[..good.len() - 8],
            &task("<Exec><Command>&nope;</Command></Exec>"),
        ] {
            assert_eq!(parse_task(r"\T", bad), [], "{bad:?}");
        }
    }
}

#[cfg(all(test, windows))]
mod held_tests {
    use super::*;
    use crate::winpath::{oplock::Oplock, oplock::held};

    #[test]
    fn task_files_that_are_held_are_waited_for_once() {
        let folder = std::env::temp_dir().join(format!("tripwarden-tasks-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        let tasks = ["a", "b", "c"].map(|name| folder.join(name));
        for task in &tasks {
            std::fs::write(task, b"<Task/>").expect("write");
        }
        let _others = [Oplock::file(&tasks[1]), Oplock::file(&tasks[2])];
        let limit = std::time::Duration::from_secs(9);
        let found = held(Oplock::file(&tasks[0]), limit, || {
            let mut found = Inventory::default();
            read_folder(&folder, "", &Variables::default(), &mut found);
            found
        });
        drop(_others);
        std::fs::remove_dir_all(&folder).expect("remove folder");
        assert_eq!(found.failed.len(), 3);
    }
}
