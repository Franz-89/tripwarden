//! `status` and `findings`: asks the running service and writes text for people.

use std::io::Write;
use std::time::Duration;

use tripwarden_protocol::{FindingSummary, PageLimit, Request, Response, State, Status};
use tripwarden_win::pipe::{Client, ClientError};

use crate::service::{date, one_line};

const WAIT: Duration = Duration::from_secs(120);

pub(crate) fn status(pipe: &str, out: &mut impl Write) -> Result<(), String> {
    let mut client = connect(pipe)?;
    match ask(&mut client, Request::Status)? {
        Response::Status(status) => write_status(&status, out).map_err(|error| error.to_string()),
        other => Err(refused(&other)),
    }
}

pub(crate) fn findings(pipe: &str, out: &mut impl Write) -> Result<(), String> {
    let mut client = connect(pipe)?;
    let limit = PageLimit::new(PageLimit::MAX).ok_or("no page limit")?;
    let mut cursor = None;
    let mut count = 0;
    loop {
        let page = match ask(&mut client, Request::Findings { cursor, limit })? {
            Response::Findings(page) => page,
            other => return Err(refused(&other)),
        };
        // One merged into a later finding is told by that one.
        for finding in page.items.iter().filter(|f| f.state != State::Superseded) {
            write_finding(finding, out).map_err(|error| error.to_string())?;
            count += 1;
        }
        // A cursor that does not go down would list for ever.
        match page.next {
            Some(next) if cursor.is_none_or(|cursor| next < cursor) => cursor = Some(next),
            _ => break,
        }
    }
    writeln!(out, "findings: {count}").map_err(|error| error.to_string())
}

fn connect(pipe: &str) -> Result<Client, String> {
    Client::connect(pipe).map_err(|error| match error {
        ClientError::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
            "the service is not running".to_owned()
        }
        error => one_line(&error.to_string()),
    })
}

fn ask(client: &mut Client, request: Request) -> Result<Response, String> {
    client
        .call(request, WAIT)
        .map_err(|error| one_line(&error.to_string()))
}

fn refused(response: &Response) -> String {
    match response {
        Response::Error(code) => format!("the service refused: {code:?}"),
        _ => "the service gave an unexpected answer".to_owned(),
    }
}

fn write_status(status: &Status, out: &mut impl Write) -> std::io::Result<()> {
    let yes = |on: bool| if on { "yes" } else { "no" };
    writeln!(out, "protecting: {}", yes(status.protecting))?;
    writeln!(out, "observe only: {}", yes(status.settings.observe_only))?;
    writeln!(out, "check running: {}", yes(status.check_running))?;
    writeln!(out, "open, to review: {}", status.open_review)?;
    writeln!(out, "open, high: {}", status.open_high)?;
    writeln!(out, "lost events: {}", status.lost_events)?;
    let failed: Vec<String> = status
        .failed_parts
        .iter()
        .map(|part| format!("{part:?}"))
        .collect();
    let failed = if failed.is_empty() {
        "none".to_owned()
    } else {
        failed.join(", ")
    };
    writeln!(out, "parts not working: {failed}")?;
    writeln!(out, "YARA rules: {}", yes(status.settings.yara_rules))?;
    writeln!(out, "hash lists: {}", yes(status.settings.hash_lists))
}

fn write_finding(finding: &FindingSummary, out: &mut impl Write) -> std::io::Result<()> {
    let rules: Vec<String> = finding
        .rules
        .iter()
        .map(|rule| format!("{rule:?}"))
        .collect();
    writeln!(
        out,
        "{}\t{:?}\t{:?}\t{}\t{}",
        finding.id,
        finding.level,
        finding.state,
        date(finding.last_at),
        rules.join(", ")
    )
}
