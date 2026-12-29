//! Reading again what a decision is about, just before it is confirmed.

use tripwarden_protocol::{
    ErrorCode, FindingView, IgnoredItem, Page, PageLimit, QuarantinedItem, Request, Response, Run,
    Settings,
};

use crate::decision::Decision;
use crate::input::Failed;

/// The most pages a list is followed for.
const PAGES: usize = 100;

/// What a decision is about, as the service has it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fresh {
    Finding {
        view: Box<FindingView>,
        settings: Settings,
    },
    Run(Run),
    Quarantined(QuarantinedItem),
    Ignored(IgnoredItem),
    Settings(Settings),
    /// The service knows nothing with that number.
    Missing,
    /// The service does not say, and why.
    Refused(ErrorCode),
}

/// Reads what `decision` is about. `ask` sends one request and waits for its answer.
pub fn read_fresh(
    decision: &Decision,
    mut ask: impl FnMut(Request) -> Result<Response, Failed>,
) -> Result<Fresh, Failed> {
    match read(decision, &mut ask) {
        Ok(fresh) => Ok(fresh),
        Err(Unread::Missing) => Ok(Fresh::Missing),
        Err(Unread::Refused(code)) => Ok(Fresh::Refused(code)),
        Err(Unread::Failed(failed)) => Err(failed),
    }
}

/// Why something was not read.
enum Unread {
    Missing,
    Refused(ErrorCode),
    Failed(Failed),
}

/// Another answer than the one expected.
fn other(response: &Response) -> Unread {
    match response {
        Response::Error(ErrorCode::NotFound) => Unread::Missing,
        Response::Error(code) => Unread::Refused(*code),
        _ => Unread::Failed(Failed::Unreadable),
    }
}

type Ask<'a> = &'a mut dyn FnMut(Request) -> Result<Response, Failed>;

fn read(decision: &Decision, ask: Ask) -> Result<Fresh, Unread> {
    match *decision {
        Decision::Act { finding, .. }
        | Decision::Dismiss { finding, .. }
        | Decision::Ignore { finding, .. } => {
            let request = Request::Finding { id: finding };
            let view = match ask(request).map_err(Unread::Failed)? {
                Response::Finding(view) => view,
                response => return Err(other(&response)),
            };
            let settings = settings(ask)?;
            Ok(Fresh::Finding { view, settings })
        }
        Decision::Undo { run, .. } => find(
            ask,
            |cursor, limit| Request::History { cursor, limit },
            |response| match response {
                Response::History(page) => Ok(page),
                response => Err(other(&response)),
            },
            |one| one.run,
            run,
        )
        .map(Fresh::Run),
        Decision::Restore { item } | Decision::Delete { item } => find(
            ask,
            |cursor, limit| Request::QuarantineList { cursor, limit },
            |response| match response {
                Response::QuarantineList(page) => Ok(page),
                response => Err(other(&response)),
            },
            |one| one.item,
            item,
        )
        .map(Fresh::Quarantined),
        Decision::Unignore { item } => find(
            ask,
            |cursor, limit| Request::IgnoredItems { cursor, limit },
            |response| match response {
                Response::IgnoredItems(page) => Ok(page),
                response => Err(other(&response)),
            },
            |one| one.item,
            item,
        )
        .map(Fresh::Ignored),
        Decision::Set(_) => settings(ask).map(Fresh::Settings),
    }
}

fn settings(ask: Ask) -> Result<Settings, Unread> {
    match ask(Request::Status).map_err(Unread::Failed)? {
        Response::Status(status) => Ok(status.settings),
        response => Err(other(&response)),
    }
}

/// The one with this `number` in a list that comes latest first.
fn find<T>(
    ask: Ask,
    request: impl Fn(Option<u64>, PageLimit) -> Request,
    page: impl Fn(Response) -> Result<Page<T>, Unread>,
    number_of: impl Fn(&T) -> u64,
    number: u64,
) -> Result<T, Unread> {
    let unreadable = Unread::Failed(Failed::Unreadable);
    let Some(limit) = PageLimit::new(PageLimit::MAX) else {
        return Err(unreadable);
    };
    let mut cursor = None;
    for _ in 0..PAGES {
        let found = page(ask(request(cursor, limit)).map_err(Unread::Failed)?)?;
        for one in found.items {
            if number_of(&one) == number {
                return Ok(one);
            }
            if number_of(&one) < number {
                return Err(Unread::Missing);
            }
        }
        match found.next {
            None => return Err(Unread::Missing),
            // A cursor that does not go down would list for ever.
            Some(next) if cursor.is_none_or(|cursor| next < cursor) => cursor = Some(next),
            Some(_) => break,
        }
    }
    // Whether it is there is not known: it must not be told as gone.
    Err(unreadable)
}
