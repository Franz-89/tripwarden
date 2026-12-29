//! Who reads: the names to leave out of the texts, the time zone and the language.
use std::time::{SystemTime, UNIX_EPOCH};
use tripwarden_view::{Context, Language, Timestamp};
use windows_sys::Win32::{
    Globalization::GetUserDefaultUILanguage,
    System::{
        SystemInformation::ComputerNameNetBIOS,
        SystemInformation::GetComputerNameExW,
        Time::{GetTimeZoneInformation, TIME_ZONE_ID_INVALID, TIME_ZONE_INFORMATION},
        WindowsProgramming::GetUserNameW,
    },
};

/// Windows gives it as `TIME_ZONE_ID_DAYLIGHT`.
const DAYLIGHT: u32 = 2;
const LANG_ITALIAN: u16 = 0x10;

/// Milliseconds since 1970.
pub(crate) fn now() -> Timestamp {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Timestamp(i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
}

/// `language` when the user chose one.
pub(crate) fn context(language: Option<Language>) -> Context {
    Context {
        user_name: name(|buffer, length| {
            // SAFETY: the buffer is as long as stated.
            unsafe { GetUserNameW(buffer, length) }
        }),
        computer_name: name(|buffer, length| {
            // SAFETY: the buffer is as long as stated.
            unsafe { GetComputerNameExW(ComputerNameNetBIOS, buffer, length) }
        }),
        now: now(),
        utc_offset_minutes: utc_offset_minutes(),
        language: language.unwrap_or_else(language_of_windows),
    }
}

/// The language that Windows shows itself in.
pub(crate) fn language_of_windows() -> Language {
    // SAFETY: the call has no arguments.
    let id = unsafe { GetUserDefaultUILanguage() };
    // The low ten bits are the language without the country.
    if id & 0x3ff == LANG_ITALIAN {
        Language::Italian
    } else {
        Language::English
    }
}

/// Local time minus UTC.
pub(crate) fn utc_offset_minutes() -> i32 {
    let mut zone = TIME_ZONE_INFORMATION::default();
    // SAFETY: the structure is writable.
    let now = unsafe { GetTimeZoneInformation(&mut zone) };
    let season = match now {
        TIME_ZONE_ID_INVALID => return 0,
        DAYLIGHT => zone.DaylightBias,
        _ => zone.StandardBias,
    };
    -(zone.Bias + season)
}

/// Empty when Windows does not say.
fn name(read: impl FnOnce(*mut u16, *mut u32) -> i32) -> String {
    let mut buffer = [0_u16; 257];
    let mut length = buffer.len() as u32;
    if read(buffer.as_mut_ptr(), &mut length) == 0 {
        return String::new();
    }
    let end = buffer.iter().position(|unit| *unit == 0).unwrap_or(0);
    String::from_utf16_lossy(&buffer[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_says_who_reads() {
        let reader = context(None);
        assert!(!reader.user_name.is_empty());
        assert!(!reader.computer_name.is_empty());
        assert!((-12 * 60..=14 * 60).contains(&reader.utc_offset_minutes));
        assert_eq!(reader.language, language_of_windows());
        assert_eq!(context(Some(Language::Italian)).language, Language::Italian);
    }
}
