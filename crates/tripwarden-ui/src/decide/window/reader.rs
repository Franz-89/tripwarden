//! What a screen reader is told and what it asks for.
use super::App;
use crate::{
    screen::{Content, Target},
    uia::{self, Bridge, News},
};
use std::{mem::discriminant, sync::Arc};

impl App {
    pub(super) fn tree(&self) -> uia::Tree {
        let dialog = &self.dialog;
        uia::question(&dialog.content(), dialog.sheet(), dialog.state())
    }

    /// Tells the reader, if there is one, what is on the screen now.
    pub(super) fn inform(&mut self) {
        let Some(bridge) = self.reader.bridge() else {
            return;
        };
        let usable = self.dialog.sheet().usable(Target::Confirm);
        let now = (self.dialog.generation(), usable);
        if std::mem::replace(&mut self.read, now) != now {
            let tree = self.tree();
            self.reader.show(tree, self.geometry.dpi);
        } else {
            let state = self.dialog.state();
            self.reader.look(uia::View {
                scroll: state.scroll,
                focus: state.focus,
                ..bridge.view()
            });
        }
        // The keyboard starts on the way out, after the question: who does not see it hears it.
        let stage = discriminant(self.dialog.stage());
        if self.told.replace(stage) != Some(stage) {
            let content = self.dialog.content();
            let text = match content {
                Content::Working { label, .. } => label.into(),
                _ => uia::sentences(uia::words(&content)),
            };
            self.reader.say(text);
        }
        self.reader.post();
    }

    /// A screen reader asks what is in the window.
    pub(super) fn reader(&mut self) -> Option<Arc<Bridge>> {
        if !self.reader.is_there() {
            let tree = self.tree();
            self.reader.arrive(self.window, self.geometry.dpi, tree);
            self.inform();
        }
        self.reader.bridge()
    }

    /// The reader asked for something to be done. Returns whether to close the window now.
    pub(super) fn serve(&mut self) -> bool {
        let acts = self.reader.bridge().map(|bridge| bridge.acts());
        for act in acts.into_iter().flatten() {
            let leave = self.event(|dialog, now| dialog.serve(act, now));
            if self.dialog.has_left() {
                // What was asked for after the way out is dropped.
                return leave;
            }
        }
        false
    }

    pub(super) fn news(&mut self) -> Option<News> {
        self.reader.news()
    }

    pub(super) fn keyboard(&mut self) {
        self.reader.focus();
    }

    pub(super) fn part(&mut self) -> Option<Arc<Bridge>> {
        self.reader.end()
    }
}
