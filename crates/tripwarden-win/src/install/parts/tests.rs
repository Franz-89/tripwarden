//! With a registry in memory: the one of this PC is never opened.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::Path;

use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_ARGUMENT_ARRAY, FORMAT_MESSAGE_FROM_HMODULE, FormatMessageW,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LoadLibraryExW,
};

use super::*;
use crate::autostart::command_target;

const WINDOW: &str = r"C:\Program Files\Tripwarden\tripwarden-ui.exe";
const COMMAND: &str = r#""C:\Program Files\Tripwarden\tripwarden-ui.exe" --tray"#;

/// Keys by their path in small letters, with their values.
#[derive(Default)]
struct Pretended {
    keys: BTreeMap<String, Vec<(String, Data)>>,
    /// How many writes are still done before one fails.
    writes: Option<usize>,
}

fn value_of(data: &Data) -> Value {
    match data {
        Data::Text(text) | Data::Expanding(text) => Value::Text(text.clone()),
        Data::Number(number) => Value::Number(*number),
    }
}

impl Pretended {
    fn with(key: &str, values: &[(&str, Data)]) -> Self {
        let mut this = Self::default();
        let values = values.iter();
        let values = values.map(|(name, data)| ((*name).to_owned(), data.clone()));
        this.keys.insert(key.to_lowercase(), values.collect());
        this
    }
}

impl Registry for Pretended {
    fn value(&mut self, key: &str, name: &str) -> io::Result<Option<Value>> {
        let values = self.keys.get(&key.to_lowercase());
        let mut values = values.into_iter().flatten();
        let found = values.find(|(known, _)| known.eq_ignore_ascii_case(name));
        Ok(found.map(|(_, data)| value_of(data)))
    }

    fn contents(&mut self, key: &str) -> io::Result<Option<Contents>> {
        let below = key.to_lowercase() + r"\";
        let keys = self.keys.keys().any(|key| key.starts_with(&below));
        let values = self.keys.get(&key.to_lowercase());
        Ok(values.map(|values| Contents {
            values: values
                .iter()
                .map(|(name, data)| (name.clone(), value_of(data)))
                .collect(),
            keys,
        }))
    }

    fn set(&mut self, key: &str, name: &str, data: &Data) -> io::Result<()> {
        let values = self.keys.entry(key.to_lowercase()).or_default();
        if let Some(left) = &mut self.writes {
            *left = left
                .checked_sub(1)
                .ok_or_else(|| io::Error::other("no more"))?;
        }
        values.retain(|(known, _)| !known.eq_ignore_ascii_case(name));
        values.push((name.to_owned(), data.clone()));
        Ok(())
    }

    fn delete_value(&mut self, key: &str, name: &str) -> io::Result<()> {
        if let Some(values) = self.keys.get_mut(&key.to_lowercase()) {
            values.retain(|(known, _)| !known.eq_ignore_ascii_case(name));
        }
        Ok(())
    }

    fn delete_key(&mut self, key: &str) -> io::Result<()> {
        self.keys.remove(&key.to_lowercase());
        Ok(())
    }
}

/// No process is ever looked for.
struct Nobody;

impl Processes for Nobody {
    type Process = ();
    fn find(&mut self) -> Step<closing::Found<()>> {
        Ok(closing::Found {
            ours: Vec::new(),
            unknown: Vec::new(),
        })
    }
    fn id(&self, (): &()) -> u32 {
        0
    }
    fn ask(&mut self, (): &()) -> bool {
        false
    }
    fn end(&mut self, (): &()) {}
    fn ended(&mut self, (): &(), _within: std::time::Duration) -> bool {
        true
    }
}

fn parts(registry: Pretended) -> Parts<Pretended, Nobody> {
    Parts {
        window: PathBuf::from(WINDOW),
        start_menu: None,
        registry,
        processes: Nobody,
    }
}

fn text(text: &str) -> Data {
    Data::Text(text.into())
}

#[test]
fn the_autostart_is_one_value_that_runs_our_file_and_no_other() {
    let others = [("Other", text(r"C:\Program Files\Other\other.exe"))];
    let mut parts = parts(Pretended::with(RUN, &others));
    assert_eq!(parts.add(Part::Autostart), Ok(Outcome::Changed));
    let run = &parts.registry.keys[&RUN.to_lowercase()];
    assert_eq!(run.len(), 2);
    assert_eq!(run[1], (NAME.to_owned(), text(COMMAND)));
    // As the service reads it, even with a program where an unquoted path would end.
    let target = command_target(COMMAND, &|_| None, &|_| true).expect("a target");
    assert_eq!(target.text, WINDOW);

    assert_eq!(parts.add(Part::Autostart), Ok(Outcome::Unchanged));
    assert_eq!(parts.remove(Part::Autostart), Ok(Outcome::Changed));
    assert_eq!(parts.remove(Part::Autostart), Ok(Outcome::Unchanged));
    assert_eq!(
        parts.registry.keys[&RUN.to_lowercase()],
        [("Other".to_owned(), others[0].1.clone())]
    );
}

#[test]
fn an_autostart_of_the_name_that_is_not_exactly_ours_is_left() {
    for (name, data) in [
        (NAME, text(r"C:\Users\user\AppData\Local\Temp\x.exe")),
        ("TRIPWARDEN", text("")),
        (NAME, Data::Number(1)),
        // Ours, with something more or something less.
        (NAME, text(&format!("{COMMAND} & calc"))),
        (NAME, text(&COMMAND.replace('"', ""))),
        (NAME, text(&COMMAND.replace("Files", "Files (x86)"))),
    ] {
        let mut parts = parts(Pretended::with(RUN, &[(name, data.clone())]));
        for outcome in [parts.add(Part::Autostart), parts.remove(Part::Autostart)] {
            let Ok(Outcome::NotOurs(place)) = outcome else {
                panic!("{data:?}: {outcome:?}");
            };
            assert!(place.contains(r"HKLM\Software"), "{place}");
        }
        let left = &parts.registry.keys[&RUN.to_lowercase()];
        assert_eq!(left, &[(name.to_owned(), data)]);
    }
}

#[test]
fn the_event_source_is_made_repaired_and_removed() {
    let mut parts = parts(Pretended::default());
    assert_eq!(parts.add(Part::EventSource), Ok(Outcome::Changed));
    let written = parts.registry.keys[&SOURCE.to_lowercase()].clone();
    assert_eq!(written.len(), 2);
    assert_eq!(parts.add(Part::EventSource), Ok(Outcome::Unchanged));

    // Interrupted after the key, and after the first value.
    for writes in [0, 1] {
        parts.registry = Pretended {
            writes: Some(writes),
            ..Pretended::default()
        };
        parts.add(Part::EventSource).unwrap_err();
        parts.registry.writes = None;
        assert_eq!(parts.add(Part::EventSource), Ok(Outcome::Changed));
        assert_eq!(parts.registry.keys[&SOURCE.to_lowercase()], written);
    }
    assert_eq!(parts.remove(Part::EventSource), Ok(Outcome::Changed));
    assert!(parts.registry.keys.is_empty());
    assert_eq!(parts.remove(Part::EventSource), Ok(Outcome::Unchanged));
}

#[test]
fn an_event_source_with_anything_else_in_it_is_left() {
    let ours = source();
    let [types, file] = &ours;
    for values in [
        &[("EventMessageFile", text(r"C:\Users\user\x.dll"))][..],
        &[
            types.clone(),
            file.clone(),
            ("CategoryCount", Data::Number(1)),
        ],
        &[file.clone(), ("TypesSupported", Data::Number(1))],
    ] {
        let mut parts = parts(Pretended::with(SOURCE, values));
        for outcome in [
            parts.add(Part::EventSource),
            parts.remove(Part::EventSource),
        ] {
            assert!(matches!(outcome, Ok(Outcome::NotOurs(_))), "{outcome:?}");
        }
        let left = &parts.registry.keys[&SOURCE.to_lowercase()];
        assert_eq!(left.len(), values.len());
    }
    let mut parts = parts(Pretended::with(SOURCE, &ours));
    let below = format!(r"{SOURCE}\Below").to_lowercase();
    parts.registry.keys.insert(below, Vec::new());
    let outcome = parts.remove(Part::EventSource);
    assert!(matches!(outcome, Ok(Outcome::NotOurs(_))), "{outcome:?}");
}

#[test]
fn without_a_start_menu_the_rest_goes_on() {
    let error = parts(Pretended::default()).add(Part::Shortcut).unwrap_err();
    assert!(error.contains("Start menu"), "{error}");
}

/// Reads the file of Windows and changes nothing.
#[test]
fn the_message_file_of_windows_passes_our_text_through() {
    let name = Path::new(MESSAGES).file_name().unwrap().to_str().unwrap();
    let file = wide(name);
    let how =
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_SEARCH_SYSTEM32;
    // SAFETY: a NUL-terminated name, opened as data; released below.
    let module = unsafe { LoadLibraryExW(file.as_ptr(), std::ptr::null_mut(), how) };
    assert!(!module.is_null(), "{}", io::Error::last_os_error());
    let ours = "the service stopped: 100% \"sure\" %1";
    let words = wide(ours);
    let inserted = [words.as_ptr().cast::<c_void>()];
    let mut buffer = [0u16; 512];
    // SAFETY: the module is loaded, the buffer as long as stated, and the only text inserted by
    // the message is the first of `inserted`.
    let length = unsafe {
        let length = FormatMessageW(
            FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ARGUMENT_ARRAY,
            module,
            EVENT_ID,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            inserted.as_ptr().cast(),
        );
        FreeLibrary(module);
        length
    };
    let shown = String::from_utf16_lossy(&buffer[..length as usize]);
    assert_eq!(shown.trim_end(), ours);
}
