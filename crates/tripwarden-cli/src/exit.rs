//! How a command ends.

use tripwarden_protocol::{CheckOutcome, CheckResult, ErrorCode};

use crate::args::FailOn;
use crate::link::LinkError;
use crate::text::{COMMAND_CHARS, sentence, shown};

/// The exit codes. They are the same with and without `--json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    Done = 0,
    Failed = 1,
    NeedsAdministrator = 2,
    WrongUse = 3,
    /// The service is not running or cannot be talked to.
    Unreachable = 4,
    /// The service will not do it as things stand: changed meanwhile, busy, only observing, or
    /// there is nothing with that number.
    Refused = 5,
    /// Something open was found, or something in the files of `scan`; only when asked with
    /// `--fail-on` or `--until-finding`.
    Found = 6,
    /// A check or a scan did not examine everything, or a list was cut before its end: never
    /// taken for all clear.
    CheckIncomplete = 7,
}

impl Exit {
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// Why a command did not do what was asked: a stable word for scripts, a sentence for people and
/// the code to end with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: &'static str,
    pub message: String,
    pub exit: Exit,
}

impl Failure {
    pub(crate) fn new(code: &'static str, exit: Exit, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            exit,
        }
    }
}

impl From<LinkError> for Failure {
    fn from(error: LinkError) -> Self {
        let unreachable = |code, message: String| Self::new(code, Exit::Unreachable, message);
        match error {
            LinkError::NotRunning => unreachable(
                "service_not_running",
                "the service is not running".to_owned(),
            ),
            LinkError::Denied => unreachable(
                "connection_refused",
                "the pipe of the service refused this program".to_owned(),
            ),
            LinkError::VersionMismatch { ours, theirs } => unreachable(
                "version_mismatch",
                format!("the service speaks version {theirs}, this program version {ours}"),
            ),
            LinkError::Lost(why) => unreachable(
                "connection_lost",
                format!(
                    "the connection to the service was lost: {}",
                    shown(&why, COMMAND_CHARS)
                ),
            ),
            LinkError::NotTheService => unreachable(
                "not_the_service",
                "the pipe does not belong to the service: nothing is sent over it".to_owned(),
            ),
        }
    }
}

impl From<ErrorCode> for Failure {
    fn from(error: ErrorCode) -> Self {
        let (code, exit) = match error {
            ErrorCode::Changed => ("changed", Exit::Refused),
            ErrorCode::NotFound => ("not_found", Exit::Refused),
            ErrorCode::NotAuthorized => ("needs_administrator", Exit::NeedsAdministrator),
            ErrorCode::InvalidRequest => ("invalid_request", Exit::Refused),
            ErrorCode::ObserveOnly => ("observe_only", Exit::Refused),
            ErrorCode::Busy => ("busy", Exit::Refused),
            ErrorCode::ActionRunning => ("action_running", Exit::Refused),
            ErrorCode::OthersCheck => ("others_check", Exit::Refused),
            ErrorCode::StorageFull => ("storage_full", Exit::Refused),
            ErrorCode::TooLarge => ("too_large", Exit::Failed),
            ErrorCode::Internal => ("internal", Exit::Failed),
        };
        Self::new(code, exit, sentence(error))
    }
}

/// The code `check` ends with. `found` says that something open was found at the level of
/// `fail_on`, `truncated` that not all findings could be listed, and `check` is `None` when how
/// the check ended is not known.
///
/// A check that did not complete, or whose findings could not all be listed, is never a success.
/// What was left out of a complete one (items not read, files still to be analyzed) counts when
/// a verdict was asked for with `--fail-on`.
pub fn check_exit(
    fail_on: Option<FailOn>,
    check: Option<&CheckResult>,
    found: bool,
    truncated: bool,
) -> Exit {
    if found {
        return Exit::Found;
    }
    let complete = check.is_some_and(|check| {
        check.outcome == CheckOutcome::Complete
            && (fail_on.is_none() || (check.items_not_read == 0 && check.analyses_waiting == 0))
    });
    if complete && !truncated {
        Exit::Done
    } else {
        Exit::CheckIncomplete
    }
}
