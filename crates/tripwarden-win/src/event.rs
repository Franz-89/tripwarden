//! Process events as delivered to callers, independent of where they were collected.

/// Milliseconds between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
const FILETIME_UNIX_EPOCH_MS: i64 = 11_644_473_600_000;

/// Process creation metadata delivered by ETW.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcess {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub time_ms: i64,
    pub image: Option<String>,
    pub command_line: Option<String>,
}

/// Process lifecycle events produced by `ProcessTrace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawEvent {
    Started(RawProcess),
    Ended { pid: u32, time_ms: i64 },
}

pub(crate) fn filetime_to_unix_ms(filetime_100ns: i64) -> i64 {
    (filetime_100ns / 10_000).saturating_sub(FILETIME_UNIX_EPOCH_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_filetime_to_unix_ms() {
        // 1970-01-01T00:00:00Z in Windows FILETIME (100-ns ticks since 1601-01-01).
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), 0);
        // 1970-01-01T00:00:01.234Z.
        assert_eq!(filetime_to_unix_ms(116_444_736_012_340_000), 1_234);
    }
}
