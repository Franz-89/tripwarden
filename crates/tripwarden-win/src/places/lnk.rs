//! The parts of a shortcut file (MS-SHLLINK) that say what it starts, read from bytes that
//! anyone may have written. Nothing is resolved. What is not needed is skipped over, so that
//! however large a part of the file is, it cannot keep the rest from being read.

use std::io::{self, Read, Seek, SeekFrom};

const HEADER_BYTES: usize = 0x4C;
/// `00021401-0000-0000-C000-000000000046`.
pub(crate) const CLASS: [u8; 16] = [
    0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46,
];
const HAS_ID_LIST: u32 = 0x1;
const HAS_LINK_INFO: u32 = 0x2;
const HAS_NAME: u32 = 0x4;
const HAS_RELATIVE_PATH: u32 = 0x8;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const HAS_ICON_LOCATION: u32 = 0x40;
const IS_UNICODE: u32 = 0x80;
const FORCE_NO_LINK_INFO: u32 = 0x100;
const HAS_ENVIRONMENT: u32 = 0x200;
/// Extra data block with the path written with environment variables.
const ENVIRONMENT_BLOCK: u32 = 0xA000_0001;
/// Its size: 260 bytes of narrow text and 260 units of UTF-16 after eight bytes.
const ENVIRONMENT_BYTES: usize = 788;
/// Most extra data blocks and items of a list looked at.
const MAX_BLOCKS: usize = 64;
/// Most of the link information that is loaded: the rest is skipped.
const MAX_INFO_BYTES: usize = 64 * 1024;
/// The longest path, or line of arguments, that Windows takes.
const MAX_CHARS: usize = 32_767;

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Link {
    /// The paths the file names, the one Windows prefers first. They can disagree.
    pub targets: Vec<String>,
    /// Relative to the folder of the shortcut.
    pub relative: Option<String>,
    pub arguments: String,
}

/// `None` when the file is not a shortcut, is cut short of what it announces, or holds text
/// longer than Windows takes. An error says that the file could not be read, or that what it
/// says is beyond what is loaded: that is not to say it is no shortcut.
pub(crate) fn parse(file: &mut (impl Read + Seek)) -> io::Result<Option<Link>> {
    match read(file) {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        read => read,
    }
}

fn read(file: &mut (impl Read + Seek)) -> io::Result<Option<Link>> {
    let header: [u8; HEADER_BYTES] = take(file)?;
    if dword(&header, 0) != Some(HEADER_BYTES as u32) || header.get(4..20) != Some(&CLASS) {
        return Ok(None);
    }
    let flags = dword(&header, 20).unwrap_or_default();
    let unicode = flags & IS_UNICODE != 0;
    let mut link = Link::default();

    let (mut listed, mut named) = (None, None);
    if flags & HAS_ID_LIST != 0 {
        let size = usize::from(u16::from_le_bytes(take(file)?));
        match id_list_path(&bytes(file, size)?) {
            Some(Listed::Path(path)) => listed = Some(path),
            Some(Listed::Name(name)) => named = Some(name),
            None => {}
        }
    }
    let mut informed = None;
    if flags & HAS_LINK_INFO != 0 {
        let start = file.stream_position()?;
        let size = u32::from_le_bytes(take(file)?);
        // The structure is there even when it is not to be used.
        if flags & FORCE_NO_LINK_INFO == 0 {
            file.seek(SeekFrom::Start(start))?;
            let info = bytes(file, (size as usize).min(MAX_INFO_BYTES))?;
            informed = link_info_path(&info);
            if informed.is_none() && size as usize > MAX_INFO_BYTES {
                return Err(io::Error::other("a path beyond what is loaded"));
            }
        }
        skip_to(file, start + u64::from(size))?;
    }
    for flag in [
        HAS_NAME,
        HAS_RELATIVE_PATH,
        HAS_WORKING_DIR,
        HAS_ARGUMENTS,
        HAS_ICON_LOCATION,
    ] {
        if flags & flag == 0 {
            continue;
        }
        let count = usize::from(u16::from_le_bytes(take(file)?));
        let length = if unicode { count * 2 } else { count };
        if !matches!(flag, HAS_RELATIVE_PATH | HAS_ARGUMENTS) {
            let at = file.stream_position()?;
            skip_to(file, at + length as u64)?;
            continue;
        }
        if count > MAX_CHARS {
            return Ok(None);
        }
        let text = bytes(file, length)?;
        let text = if unicode { wide(&text) } else { narrow(&text) };
        match flag {
            HAS_RELATIVE_PATH => link.relative = Some(text).filter(|t| !t.is_empty()),
            _ => link.arguments = text,
        }
    }
    // Windows starts what the file names even when the blocks after it are cut.
    let environment = match (flags & HAS_ENVIRONMENT != 0).then(|| environment_path(file)) {
        Some(Err(error)) if error.kind() != io::ErrorKind::UnexpectedEof => return Err(error),
        Some(Ok(path)) => path,
        _ => None,
    };
    // A name alone says the least: it comes after every path.
    link.targets = [environment, listed, informed, named]
        .into_iter()
        .flatten()
        .filter(|path| !path.is_empty())
        .collect();
    let too_long = |path: &String| path.chars().count() > MAX_CHARS;
    Ok((!link.targets.iter().any(too_long)).then_some(link))
}

fn take<const N: usize>(file: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn bytes(file: &mut impl Read, length: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; length];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Moves to `end`, which must be within the file.
fn skip_to(file: &mut (impl Read + Seek), end: u64) -> io::Result<()> {
    if file.seek(SeekFrom::End(0))? < end {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    file.seek(SeekFrom::Start(end))?;
    Ok(())
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn dword(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// UTF-16 up to the first NUL.
fn wide(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0.iter();
    let units = units.map(|&unit| u16::from_le_bytes(unit));
    char::decode_utf16(units.take_while(|&unit| unit != 0))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Text in the code page of whoever wrote it, up to the first NUL: what is not ASCII is marked
/// as unknown.
fn narrow(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| {
            if byte.is_ascii() {
                char::from(byte)
            } else {
                char::REPLACEMENT_CHARACTER
            }
        })
        .collect()
}

/// The local path of a `LinkInfo`, or `None` for a network one.
fn link_info_path(info: &[u8]) -> Option<String> {
    let header = dword(info, 4)?;
    // `VolumeIDAndLocalBasePath`.
    if dword(info, 8)? & 1 == 0 {
        return None;
    }
    let part = |plain: usize, unicode: usize| -> Option<String> {
        if header >= 0x24 {
            let at = dword(info, unicode)? as usize;
            return Some(wide(info.get(at..)?));
        }
        let at = dword(info, plain)? as usize;
        Some(narrow(info.get(at..)?))
    };
    let mut path = part(16, 28)?;
    let suffix = part(24, 32)?;
    if !suffix.is_empty() {
        if !path.ends_with('\\') {
            path.push('\\');
        }
        path.push_str(&suffix);
    }
    Some(path)
}

/// What a list of shell items says of the target.
enum Listed {
    Path(String),
    /// The name of the last file item, when the way to it is not known.
    Name(String),
}

/// The path of a list of shell items that leads through a drive, folders and a file, which is
/// how Windows writes the target on a disk. The format of the items is not published by
/// Microsoft: when the way has something else, only the name of the last file item is given.
fn id_list_path(mut list: &[u8]) -> Option<Listed> {
    let mut path: Option<String> = None;
    let mut known = true;
    let mut last = None;
    // A list is at most 64 KiB and each item takes at least two bytes.
    loop {
        let size = usize::from(word(list, 0)?);
        if size == 0 {
            break;
        }
        let item = list.get(..size)?;
        list = list.get(size..)?;
        let kind = *item.get(2)?;
        match kind & 0x70 {
            // The root, as This PC: nothing of the path.
            0x10 if path.is_none() => {}
            // A drive, as `C:\`.
            0x20 => path = Some(narrow(item.get(3..)?)),
            0x30 => {
                let name = file_name(item)?;
                match &mut path {
                    Some(path) => {
                        if !path.ends_with('\\') {
                            path.push('\\');
                        }
                        path.push_str(&name);
                        // Longer than any path: stop before the memory of it grows.
                        if path.len() > 4 * MAX_CHARS {
                            return None;
                        }
                    }
                    None => known = false,
                }
                last = Some(name);
            }
            _ => known = false,
        }
    }
    if known {
        path.map(Listed::Path)
    } else {
        last.map(Listed::Name)
    }
}

/// The name of a file or folder item: the long one of its extension block when there is one.
fn file_name(item: &[u8]) -> Option<String> {
    // Bytes of a name in the extension block, by the version of the block.
    const BLOCK: u32 = 0xBEEF_0004;
    // The last two bytes of the item tell where that block starts.
    let start = usize::from(word(item, item.len().checked_sub(2)?)?);
    if let Some(block) = item.get(start..)
        && dword(block, 4) == Some(BLOCK)
    {
        let at = match word(block, 2)? {
            0..=2 => None,
            3..=6 => Some(20),
            7 => Some(38),
            8 => Some(42),
            _ => Some(46),
        };
        if let Some(at) = at {
            let name = wide(block.get(at..)?);
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    let name = item.get(14..)?;
    // Bit 2 of the type: the name is in UTF-16.
    let name = if item[2] & 0x4 != 0 {
        wide(name)
    } else {
        narrow(name)
    };
    Some(name).filter(|name| !name.is_empty())
}

fn environment_path(file: &mut (impl Read + Seek)) -> io::Result<Option<String>> {
    for block in 0..=MAX_BLOCKS {
        let start = file.stream_position()?;
        let size = u32::from_le_bytes(take(file)?);
        if size < 4 {
            break;
        }
        if block == MAX_BLOCKS {
            return Err(io::Error::other("more blocks than are looked at"));
        }
        if size as usize >= ENVIRONMENT_BYTES
            && u32::from_le_bytes(take(file)?) == ENVIRONMENT_BLOCK
        {
            let block: [u8; ENVIRONMENT_BYTES - 8] = take(file)?;
            let path = wide(&block[260..]);
            return Ok(Some(if path.is_empty() {
                narrow(&block[..260])
            } else {
                path
            }));
        }
        skip_to(file, start + u64::from(size))?;
    }
    Ok(None)
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::Cursor;

    use super::*;

    /// The bytes of a whole file.
    pub(in crate::places) fn parsed(bytes: &[u8]) -> Option<Link> {
        parse(&mut Cursor::new(bytes)).ok().flatten()
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn item(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut item = ((body.len() + 3) as u16).to_le_bytes().to_vec();
        item.push(kind);
        item.extend(body);
        item
    }

    /// A file item with a short name and the long one in a block of version 9.
    fn file(short: &str, long: &str) -> Vec<u8> {
        let mut body = vec![0; 11];
        body.extend(short.as_bytes());
        body.push(0);
        if body.len().is_multiple_of(2) {
            body.push(0);
        }
        let start = body.len() + 3;
        let mut block = vec![0, 0, 9, 0];
        block.extend(0xBEEF_0004_u32.to_le_bytes());
        block.resize(46, 0);
        block.extend(utf16(long));
        block.extend([0, 0]);
        block.extend((start as u16).to_le_bytes());
        let length = block.len() as u16;
        block[..2].copy_from_slice(&length.to_le_bytes());
        body.extend(block);
        item(0x32, &body)
    }

    /// A shortcut with what is given: a list of items, a local path, arguments and the path
    /// written with variables.
    pub(in crate::places) fn shortcut(
        list: &[Vec<u8>],
        informed: &str,
        arguments: &str,
        environment: &str,
    ) -> Vec<u8> {
        let mut flags = IS_UNICODE | HAS_ARGUMENTS;
        let mut body = Vec::new();
        if !list.is_empty() {
            flags |= HAS_ID_LIST;
            let mut items: Vec<u8> = list.concat();
            items.extend([0, 0]);
            body.extend((items.len() as u16).to_le_bytes());
            body.extend(items);
        }
        if !informed.is_empty() {
            flags |= HAS_LINK_INFO;
            let path = [informed.as_bytes(), b"\0"].concat();
            let size = 28 + path.len() + 1;
            for word in [size, 28, 1, 0, 28, 0, size - 1] {
                body.extend((word as u32).to_le_bytes());
            }
            body.extend(path);
            body.push(0);
        }
        body.extend((arguments.encode_utf16().count() as u16).to_le_bytes());
        body.extend(utf16(arguments));
        if !environment.is_empty() {
            flags |= HAS_ENVIRONMENT;
            body.extend(0x314_u32.to_le_bytes());
            body.extend(ENVIRONMENT_BLOCK.to_le_bytes());
            body.resize(body.len() + 260, 0);
            let mut path = utf16(environment);
            path.resize(520, 0);
            body.extend(path);
        }
        body.extend([0; 4]);
        let mut bytes = (HEADER_BYTES as u32).to_le_bytes().to_vec();
        bytes.extend(CLASS);
        bytes.extend(flags.to_le_bytes());
        bytes.resize(HEADER_BYTES, 0);
        bytes.extend(body);
        bytes
    }

    fn list() -> Vec<Vec<u8>> {
        vec![
            item(0x1F, &[0x50; 17]),
            item(0x2F, b"C:\\\0\0\0"),
            item(0x31, &[&[0_u8; 11][..], b"Apps\0"].concat()),
            file("CHROME~1.EXE", "chrome browser.exe"),
        ]
    }

    #[test]
    fn every_path_a_shortcut_names_is_read() {
        let bytes = shortcut(
            &list(),
            r"C:\other.exe",
            r#"--load-extension="a b""#,
            r"%ProgramFiles%\env.exe",
        );
        let link = parsed(&bytes).expect("a shortcut");
        assert_eq!(
            link.targets,
            [
                r"%ProgramFiles%\env.exe",
                r"C:\Apps\chrome browser.exe",
                r"C:\other.exe"
            ]
        );
        assert_eq!(link.arguments, r#"--load-extension="a b""#);
        assert_eq!(link.relative, None);
    }

    #[test]
    fn more_extra_blocks_than_are_looked_at_is_not_read() {
        // Blocks before the one that names the program.
        let with = |count: usize| {
            let mut bytes = shortcut(&[], r"C:\a.exe", "", r"C:\b.exe");
            let at = bytes.len() - 4 - 0x314;
            let block = [8, 0, 0, 0, 0, 0, 0, 0];
            bytes.splice(at..at, block.repeat(count));
            parse(&mut Cursor::new(bytes))
        };
        assert!(with(MAX_BLOCKS - 1).expect("read").is_some());
        assert!(with(MAX_BLOCKS).is_err());
    }

    #[test]
    fn a_list_of_something_else_gives_no_path() {
        let other = vec![item(0x1F, &[0x50; 17]), item(0x74, &[1; 20])];
        let link = parsed(&shortcut(&other, "", "x", "")).expect("a shortcut");
        assert_eq!(link.targets, Vec::<String>::new());
    }

    #[test]
    fn cut_and_hostile_files_are_refused_without_a_panic() {
        let bytes = shortcut(&list(), r"C:\a.exe", "-x", r"C:\b.exe");
        for length in 0..bytes.len() {
            let _ = parsed(&bytes[..length]);
        }
        assert_eq!(parsed(&bytes[..HEADER_BYTES + 10]), None);
        assert_eq!(parsed(b"not a shortcut"), None);
        // Every size and offset in turn says far more than there is, or nothing.
        for at in HEADER_BYTES..bytes.len() - 3 {
            for value in [0, 1, 3, u32::MAX, 0x7FFF_FFFF] {
                let mut hostile = bytes.clone();
                hostile[at..at + 4].copy_from_slice(&value.to_le_bytes());
                let _ = parsed(&hostile);
            }
        }
    }

    #[test]
    fn link_information_that_is_not_to_be_used_is_skipped() {
        let mut bytes = shortcut(&[], r"C:\a.exe", "-x", "");
        bytes[20..24].copy_from_slice(
            &(IS_UNICODE | HAS_ARGUMENTS | HAS_LINK_INFO | FORCE_NO_LINK_INFO).to_le_bytes(),
        );
        let link = parsed(&bytes).expect("a shortcut");
        assert_eq!(link.arguments, "-x");
        assert_eq!(link.targets, Vec::<String>::new());
    }

    #[test]
    fn a_list_through_unknown_folders_gives_the_name_of_its_file() {
        let list = vec![
            item(0x1F, &[0x50; 17]),
            item(0x74, &[1; 20]),
            file("CHROME.EXE", "chrome.exe"),
        ];
        let link = parsed(&shortcut(&list, "", "x", "")).expect("a shortcut");
        assert_eq!(link.targets, ["chrome.exe"]);
    }

    #[test]
    fn a_path_longer_than_windows_takes_is_refused() {
        let long = format!(r"C:\~\{}", "a".repeat(33_000));
        assert_eq!(parsed(&shortcut(&[], &long, "", "")), None);
    }

    #[test]
    fn a_file_cut_in_its_last_blocks_is_still_a_shortcut() {
        let bytes = shortcut(&[], r"C:\a.exe", "-x", r"C:\b.exe");
        let link = parsed(&bytes[..bytes.len() - 100]).expect("a shortcut");
        assert_eq!(link.targets, [r"C:\a.exe"]);
    }

    #[test]
    fn a_large_link_information_is_skipped_and_one_cut_by_the_limit_is_not_read() {
        let mut bytes = shortcut(&[], r"C:\a.exe", "-x", "");
        let size = dword(&bytes, HEADER_BYTES).expect("size") as usize;
        let grown = 3 * 1024 * 1024;
        let at = HEADER_BYTES + size;
        bytes.splice(at..at, vec![0; grown - size]);
        bytes[HEADER_BYTES..HEADER_BYTES + 4].copy_from_slice(&(grown as u32).to_le_bytes());
        let link = parsed(&bytes).expect("a shortcut");
        assert_eq!((link.arguments.as_str(), link.targets.len()), ("-x", 1));
        // Its path is said to be past what is loaded.
        bytes[HEADER_BYTES + 16..HEADER_BYTES + 20].copy_from_slice(&200_000_u32.to_le_bytes());
        assert!(parse(&mut Cursor::new(&bytes)).is_err());
    }
}
