//! Turns findings into text a person can read, without personal data.
//!
//! Event text is written by whoever wrote the program being explained: it is
//! cleaned of characters that can mislead the reader, then redacted.
//!
//! The crate starts no program. To ask an AI program for an opinion, the
//! interface shows the request, and only if the user approves it starts the
//! described command (see [`AiCommand`] for how).
//!
//! ```
//! use tripwarden_core::{Finding, Level, Timestamp};
//! use tripwarden_explain::{AiProgram, Context, Language, command, explain, request_text};
//!
//! # let finding = Finding {
//! #     id: 1,
//! #     level: Level::Review,
//! #     clues: Vec::new(),
//! #     programs: Vec::new(),
//! #     files: Vec::new(),
//! #     actions: Vec::new(),
//! #     proxy_programs: Vec::new(),
//! #     supersedes: Vec::new(),
//! # };
//! let context = Context {
//!     user_name: "giulia".into(),
//!     computer_name: "PC-CUCINA".into(),
//!     now: Timestamp(0),
//!     utc_offset_minutes: 60,
//!     language: Language::English,
//! };
//! let explanation = explain(&finding, &context);
//! let shown = request_text(&explanation, context.language);
//! // After the user approved `shown`:
//! let ai = command(AiProgram::Claude, &explanation, context.language);
//! assert_eq!(ai.input(), shown);
//! ```

mod clean;
mod explain;
mod redact;
mod request;
mod texts;

pub use clean::clean;
pub use explain::{
    ActionText, Context, Explanation, Language, Line, Moment, Section, clue_sentences, explain,
    when,
};
pub use request::{
    AiCommand, AiProgram, Opinion, command, read_opinion, request_text, version_is_enough,
};
