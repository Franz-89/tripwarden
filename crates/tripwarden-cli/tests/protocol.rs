//! Every request of the protocol has a command, or a reason not to.

mod common;

use common::*;
use tripwarden_protocol::{IgnoreTarget, PageLimit, Request, Setting};

/// The command line that asks it, and the answers that lead there. No catch-all: a new request
/// does not compile until this is decided for it.
fn command(request: &Request) -> Option<&'static str> {
    match request {
        Request::Status | Request::SetAside => Some("status"),
        Request::Findings { .. } => Some("findings"),
        Request::Finding { .. } => Some("show 7"),
        Request::History { .. } => Some("history"),
        Request::IgnoredItems { .. } => Some("ignored"),
        Request::QuarantineList { .. } => Some("quarantine"),
        Request::Subscribe
        | Request::StartCheck
        | Request::StopCheckNumber { .. }
        | Request::LastCheck => Some("check"),
        Request::StopCheck => Some("check --stop"),
        Request::RunActions { .. } => Some("act 7 1 --yes --revision 3"),
        Request::Dismiss { .. } => Some("dismiss 7 --yes --revision 3"),
        Request::Undo { .. } => Some("undo 4 1 --yes"),
        Request::RestoreQuarantined { .. } => Some("restore 2 --yes"),
        Request::DeleteQuarantined { .. } => Some("delete 2 --yes"),
        Request::AddIgnored { .. } => Some("ignore 7 1 --yes --revision 3"),
        Request::RemoveIgnored { .. } => Some("unignore 9"),
        Request::ChangeSetting(_) => Some("set yara-rules on"),
        // `stop` asks Windows to stop the service, not the service itself.
        Request::ScanFile { .. } => Some(r"scan C:\a.exe"),
        Request::StopProtection => None,
    }
}

#[test]
fn every_request_is_made_by_a_command_that_needs_the_same_rights() {
    use tripwarden_cli::{Parsed, parse};
    let limit = PageLimit::new(1).unwrap();
    let cursor = None;
    let requests = [
        Request::Status,
        Request::SetAside,
        Request::Findings { cursor, limit },
        Request::Finding { id: 7 },
        Request::History { cursor, limit },
        Request::IgnoredItems { cursor, limit },
        Request::QuarantineList { cursor, limit },
        Request::Subscribe,
        Request::StartCheck,
        Request::StopCheck,
        Request::StopCheckNumber { number: 1 },
        Request::LastCheck,
        Request::RunActions {
            finding: 7,
            revision: 3,
            actions: vec![0],
        },
        Request::Dismiss {
            finding: 7,
            revision: 3,
        },
        Request::Undo {
            run: 4,
            steps: vec![0],
        },
        Request::RestoreQuarantined { item: 2 },
        Request::DeleteQuarantined { item: 2 },
        Request::AddIgnored {
            finding: 7,
            revision: 3,
            clue: 0,
            target: IgnoreTarget::Item,
        },
        Request::RemoveIgnored { item: 9 },
        Request::ChangeSetting(Setting::YaraRules(true)),
        Request::StopProtection,
        Request::ScanFile {
            path: r"C:\a.exe".into(),
        },
    ];
    for request in requests {
        let Some(line) = command(&request) else {
            continue;
        };
        let Ok(Parsed::Run(invocation)) = parse(&args(&format!("{line} --json"))) else {
            panic!("{line}");
        };
        assert!(
            invocation.task.needs_administrator() >= request.needs_administrator(),
            "{line}"
        );
        let mut running = status();
        running.check_running = true;
        let run = tripwarden_protocol::Run {
            run: 4,
            finding: 7,
            at: tripwarden_core::Timestamp(0),
            steps: vec![tripwarden_protocol::Step {
                action: tripwarden_core::Action::EnableDefender,
                outcome: None,
                can_undo: true,
                undone: false,
            }],
        };
        let fake = Fake::default();
        fake.2.node(r"C:\a.exe", tripwarden_cli::NodeKind::File);
        fake.0.borrow_mut().answers = match line.split_whitespace().next() {
            Some("show" | "act" | "dismiss" | "ignore") => {
                vec![Ok(tripwarden_protocol::Response::Finding(Box::new(view())))]
            }
            Some("undo") => vec![Ok(tripwarden_protocol::Response::History(page(vec![run])))],
            _ if line == "check --stop" => {
                vec![Ok(tripwarden_protocol::Response::Status(running))]
            }
            _ => Vec::new(),
        }
        .into();
        // A check is stopped by its number when its command is interrupted.
        let interrupted = matches!(request, Request::StopCheckNumber { .. });
        ran_as(&format!("{line} --json"), &fake, true, &|| interrupted);
        let same =
            |asked: &Request| std::mem::discriminant(asked) == std::mem::discriminant(&request);
        assert!(
            fake.asked().iter().any(same),
            "{line} never asks {request:?}"
        );
    }
}
