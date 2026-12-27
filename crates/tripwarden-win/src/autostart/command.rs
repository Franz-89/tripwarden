//! Which file a command line runs.

use tripwarden_core::WinPath;

/// The file that Windows would run for `command`, or `None` when that is not certain.
/// `env` gives the value of a variable and `exists` says whether a file is there.
pub fn command_target(
    command: &str,
    env: &dyn Fn(&str) -> Option<String>,
    exists: &dyn Fn(&str) -> bool,
) -> Option<WinPath> {
    let expanded = expand(command, env);
    let text = expanded.trim();
    let path = match text.strip_prefix('"') {
        Some(rest) => quoted(rest.split('"').next()?, env, exists)?,
        // Windows tries each prefix that ends at a space, shortest first.
        None => text
            .char_indices()
            .filter(|(_, c)| c.is_whitespace())
            .map(|(end, _)| end)
            .chain([text.len()])
            .find_map(|end| unquoted(text[..end].trim_end(), env, exists))?,
    };
    Some(WinPath {
        lossy: path.contains(char::REPLACEMENT_CHARACTER),
        text: path,
    })
}

/// A path between quotes is what it says, even when the file is gone.
fn quoted(
    path: &str,
    env: &dyn Fn(&str) -> Option<String>,
    exists: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let path = normalize(path, env)?;
    if !is_absolute(&path) {
        return search(&path, env, exists);
    }
    if has_extension(&path) || exists(&path) {
        return Some(path);
    }
    let program = format!("{path}.exe");
    exists(&program).then_some(program)
}

/// Without quotes only a file that is there tells where the program name ends.
fn unquoted(
    prefix: &str,
    env: &dyn Fn(&str) -> Option<String>,
    exists: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let path = normalize(prefix, env)?;
    if !is_absolute(&path) {
        return search(&path, env, exists);
    }
    let path = with_extension(path);
    exists(&path).then_some(path)
}

/// Looks for a name without a folder in the Windows folders.
fn search(
    name: &str,
    env: &dyn Fn(&str) -> Option<String>,
    exists: &dyn Fn(&str) -> bool,
) -> Option<String> {
    if name.is_empty() || name.contains(['\\', '/', ':']) {
        return None;
    }
    let name = with_extension(name.to_owned());
    let windows = env("SystemRoot")?;
    [format!(r"{windows}\System32"), windows]
        .into_iter()
        .map(|folder| format!(r"{folder}\{name}"))
        .find(|path| exists(path))
}

/// Removes the NT prefixes; `None` when a variable is left unresolved.
fn normalize(path: &str, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    if has_variable(path) {
        return None;
    }
    let path = path.strip_prefix(r"\??\").unwrap_or(path);
    let path = match path.strip_prefix(r"\\?\") {
        Some(rest) if is_absolute(rest) && !rest.starts_with('\\') => rest,
        _ => path,
    };
    let root = r"\SystemRoot\";
    match path.get(..root.len()) {
        Some(head) if head.eq_ignore_ascii_case(root) => {
            Some(format!(r"{}\{}", env("SystemRoot")?, &path[root.len()..]))
        }
        _ => Some(path.to_owned()),
    }
}

/// Replaces each known `%name%`; unknown ones stay as they are, as Windows leaves them.
pub(crate) fn expand(text: &str, env: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let value = after
            .find('%')
            .filter(|&end| end > 0)
            .and_then(|end| Some((env(&after[..end])?, end)));
        match value {
            Some((value, end)) => {
                out.push_str(&value);
                rest = &after[end + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Whether `path` still holds something that looks like `%name%`.
fn has_variable(path: &str) -> bool {
    let mut parts = path.split('%');
    // Text between two percent signs, without a folder separator, is a variable name.
    parts.next();
    let inner: Vec<&str> = parts.collect();
    inner
        .iter()
        .take(inner.len().saturating_sub(1))
        .any(|name| !name.is_empty() && !name.contains(['\\', '/']))
}

/// A drive letter followed by a separator, or a UNC path.
fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    let separator = |b: u8| b == b'\\' || b == b'/';
    match bytes {
        [drive, b':', s, ..] => drive.is_ascii_alphabetic() && separator(*s),
        [first, second, ..] => separator(*first) && separator(*second),
        _ => false,
    }
}

fn has_extension(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|name| name.contains('.'))
}

/// Windows appends `.exe` to a program name without an extension.
fn with_extension(path: String) -> String {
    if has_extension(&path) {
        path
    } else {
        format!("{path}.exe")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name.to_ascii_lowercase().as_str() {
            "systemroot" => Some(r"C:\Windows".to_owned()),
            "programfiles" => Some(r"C:\Program Files".to_owned()),
            _ => None,
        }
    }

    fn target(command: &str, files: &[&str]) -> Option<String> {
        let exists = |path: &str| files.iter().any(|f| f.eq_ignore_ascii_case(path));
        command_target(command, &env, &exists).map(|path| path.text)
    }

    const APP: &str = r"C:\Program Files\App\a.exe";

    #[test]
    fn quoted_commands_name_their_file() {
        assert_eq!(
            target(r#""C:\Program Files\App\a.exe" -x "y z""#, &[APP]),
            Some(APP.to_owned())
        );
        // Unambiguous even when the file is gone.
        assert_eq!(
            target(r#"  "C:\gone\a.exe""#, &[]),
            Some(r"C:\gone\a.exe".to_owned())
        );
        assert_eq!(
            target(r#""C:\tools\run" -x"#, &[r"C:\tools\run.exe"]),
            Some(r"C:\tools\run.exe".to_owned())
        );
        assert_eq!(target(r#""C:\tools\run""#, &[]), None);
    }

    #[test]
    fn unquoted_spaces_resolve_to_the_first_existing_file() {
        let command = r"C:\Program Files\App\a.exe -x";
        assert_eq!(target(command, &[APP]), Some(APP.to_owned()));
        assert_eq!(
            target(command, &[APP, r"C:\Program.exe"]),
            Some(r"C:\Program.exe".to_owned())
        );
        assert_eq!(
            target(r"C:\Program Files\App\a -x", &[APP]),
            Some(APP.to_owned())
        );
        assert_eq!(target(command, &[]), None);
    }

    #[test]
    fn variables_are_expanded_or_the_target_is_unknown() {
        assert_eq!(
            target(r"%ProgramFiles%\App\a.exe -x", &[APP]),
            Some(APP.to_owned())
        );
        assert_eq!(
            target(r#""%programfiles%\App\a.exe""#, &[]),
            Some(APP.to_owned())
        );
        assert_eq!(target(r#""%APPDATA%\a.exe""#, &[]), None);
        assert_eq!(target(r"%APPDATA%\a.exe", &[r"%APPDATA%\a.exe"]), None);
        // Variables in the arguments do not matter.
        assert_eq!(
            target(r"C:\Program Files\App\a.exe %1 %USERPROFILE%", &[APP]),
            Some(APP.to_owned())
        );
    }

    #[test]
    fn bare_names_are_searched_in_the_windows_folders() {
        let system = r"C:\Windows\System32\cmd.exe";
        let windows = r"C:\Windows\explorer.exe";
        assert_eq!(target("cmd /c x", &[system]), Some(system.to_owned()));
        assert_eq!(target("explorer.exe", &[windows]), Some(windows.to_owned()));
        assert_eq!(
            target(r#""cmd.exe" /c"#, &[system]),
            Some(system.to_owned())
        );
        assert_eq!(target("missing.exe", &[system]), None);
    }

    #[test]
    fn nt_prefixes_are_understood() {
        let file = r"C:\Windows\System32\s.exe";
        assert_eq!(
            target(r"\??\C:\Windows\System32\s.exe -k", &[file]),
            Some(file.to_owned())
        );
        assert_eq!(
            target(r"\SystemRoot\System32\s.exe", &[file]),
            Some(file.to_owned())
        );
        assert_eq!(
            target(r#""\\?\C:\Windows\System32\s.exe""#, &[file]),
            Some(file.to_owned())
        );
    }

    #[test]
    fn empty_and_relative_commands_are_unknown() {
        let files = [
            r"C:\Windows\System32\dir\a.exe",
            r"dir\a.exe",
            r"\a.exe",
            "C:a.exe",
        ];
        for command in [
            "",
            "   ",
            r#""""#,
            "\"",
            r"dir\a.exe",
            r"\a.exe",
            "C:a.exe",
            r".\a.exe",
        ] {
            assert_eq!(target(command, &files), None, "{command:?}");
        }
    }
}
