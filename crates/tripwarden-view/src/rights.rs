//! Which decisions can be asked for now.

use tripwarden_explain::Language;
use tripwarden_protocol::{Part, Status};

use crate::decision::Decision;
use crate::input::UserAct;
use crate::views::Button;
use crate::window_texts::texts;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Rights {
    /// The service answers.
    pub up: bool,
    /// This copy of the program may ask for a decision.
    pub possible: bool,
    pub observe_only: bool,
    pub store_failing: bool,
    pub language: Language,
}

impl Rights {
    pub fn new(up: bool, possible: bool, status: Option<&Status>, language: Language) -> Self {
        Self {
            up,
            possible,
            observe_only: status.is_some_and(|status| status.settings.observe_only),
            store_failing: status.is_some_and(|status| status.failed_parts.contains(&Part::Store)),
            language,
        }
    }

    /// Why the user cannot decide this now.
    pub fn why_not(&self, decision: &Decision) -> Option<&'static str> {
        let t = &texts(self.language).off;
        if !self.up {
            Some(&t.away)
        } else if !self.possible {
            Some(&t.not_allowed)
        } else if self.observe_only && matches!(decision, Decision::Act { .. }) {
            Some(&t.observe_only)
        } else if self.store_failing {
            Some(&t.store)
        } else {
            None
        }
    }

    pub fn button(&self, text: impl Into<String>, decision: Decision) -> Button {
        let press = match self.why_not(&decision) {
            Some(why) => Err(why.to_owned()),
            None => Ok(UserAct::Decide(decision)),
        };
        Button {
            text: text.into(),
            press,
        }
    }
}
