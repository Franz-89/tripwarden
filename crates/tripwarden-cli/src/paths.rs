//! Paths of Windows as text: this runs where `std::path` knows nothing of drives.

use tripwarden_core::WinPath;

/// The most UTF-16 units a path of Windows can have.
const LONGEST: usize = 32_767;

/// Why a path is not sent to the service: a word for scripts and a sentence.
pub(crate) type Refusal = (&'static str, &'static str);

pub(crate) const NETWORK: Refusal = (
    "network_path",
    "it is on the network, not on a disk of this PC",
);
const DEVICE: Refusal = ("device_path", "it names a device, not a file on a disk");
const NO_CURRENT: Refusal = (
    "no_current_folder",
    "it is relative, and the current folder is not on a disk of this PC",
);
const OTHER_DRIVE: Refusal = (
    "another_drive",
    "it is relative to the current folder of another drive: give the whole path",
);
const LOSSY: Refusal = (
    "unrepresentable_name",
    "its name holds characters that cannot be sent",
);
const TOO_LONG: Refusal = ("path_too_long", "its path is longer than Windows takes");

fn drive(path: &str) -> Option<char> {
    match path.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => {
            Some(char::from(drive.to_ascii_uppercase()))
        }
        _ => None,
    }
}

fn is_absolute(path: &str) -> bool {
    drive(path).is_some() && path.get(2..3) == Some("\\")
}

/// The current folder, when relative paths can start from it.
fn start(current: Option<&WinPath>) -> Result<&str, Refusal> {
    let current = current.filter(|path| !path.lossy).ok_or(NO_CURRENT)?;
    let text = current.text.strip_prefix(r"\\?\").unwrap_or(&current.text);
    is_absolute(text).then_some(text).ok_or(NO_CURRENT)
}

/// The path as the service takes it: absolute, with `\`, without `\\?\`, and without `.` and
/// `..`, which are resolved as Windows does, by the text.
pub(crate) fn full(given: &str, current: Option<&WinPath>) -> Result<String, Refusal> {
    let text = given.replace('/', "\\");
    let joined = if let Some(rest) = text.strip_prefix(r"\\?\") {
        if rest.starts_with(r"UNC\") {
            return Err(NETWORK);
        }
        if !is_absolute(rest) {
            return Err(DEVICE);
        }
        rest.to_owned()
    } else if text.starts_with(r"\\.\") {
        return Err(DEVICE);
    } else if text.starts_with(r"\\") {
        return Err(NETWORK);
    } else if is_absolute(&text) {
        text
    } else if let Some(letter) = drive(&text) {
        let current = start(current)?;
        if drive(current) != Some(letter) {
            return Err(OTHER_DRIVE);
        }
        format!(r"{current}\{}", &text[2..])
    } else if text.starts_with('\\') {
        format!("{}{text}", &start(current)?[..2])
    } else if text.is_empty() {
        return Err(("empty_path", "it is empty"));
    } else {
        format!(r"{}\{text}", start(current)?)
    };
    let mut parts = Vec::new();
    for part in joined[3..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    Ok(format!(r"{}\{}", &joined[..2], parts.join("\\")))
}

pub(crate) fn join(folder: &str, name: &str) -> String {
    let between = if folder.ends_with('\\') { "" } else { "\\" };
    format!("{folder}{between}{name}")
}

/// The folder that holds a path made by [`full`] and [`join`]; the root of a drive holds itself.
pub(crate) fn parent(path: &str) -> &str {
    match path.rfind('\\') {
        Some(at) if path[..at].ends_with(':') => &path[..=at],
        Some(at) => &path[..at],
        None => path,
    }
}

/// Whether a path made by [`full`] and [`join`] can be sent.
pub(crate) fn sendable(path: &WinPath) -> Result<(), Refusal> {
    if path.lossy {
        Err(LOSSY)
    } else if path.text.encode_utf16().count() > LONGEST {
        Err(TOO_LONG)
    } else {
        Ok(())
    }
}
