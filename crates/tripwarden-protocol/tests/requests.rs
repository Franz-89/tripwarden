//! Requests: strict reading and permissions.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tripwarden_protocol::{
    Call, Caller, ErrorCode, IgnoreTarget, PageLimit, Refused, Request, Setting, UserId, Who,
    authorize,
};

/// Every request, with whether it needs an administrator.
fn all_requests() -> Vec<(Request, bool)> {
    let limit = PageLimit::new(20).unwrap();
    let cursor = Some(3);
    vec![
        (Request::Status, false),
        (Request::SetAside, false),
        (
            Request::Dismiss {
                finding: 1,
                revision: 2,
            },
            true,
        ),
        (Request::Findings { cursor, limit }, false),
        (Request::Finding { id: 1 }, false),
        (Request::History { cursor, limit }, false),
        (Request::IgnoredItems { cursor, limit }, false),
        (Request::QuarantineList { cursor, limit }, false),
        (Request::Subscribe, false),
        (Request::StartCheck, false),
        (Request::StopCheck, false),
        (Request::StopCheckNumber { number: 3 }, false),
        (Request::LastCheck, false),
        (
            Request::RunActions {
                finding: 1,
                revision: 2,
                actions: vec![0, 1],
            },
            true,
        ),
        (
            Request::Undo {
                run: 1,
                steps: vec![0],
            },
            true,
        ),
        (Request::RestoreQuarantined { item: 1 }, true),
        (Request::DeleteQuarantined { item: 1 }, true),
        (
            Request::AddIgnored {
                finding: 1,
                revision: 2,
                clue: 0,
                target: IgnoreTarget::Folder,
            },
            true,
        ),
        (Request::RemoveIgnored { item: 1 }, true),
        (Request::ChangeSetting(Setting::ObserveOnly(false)), true),
        (Request::StopProtection, true),
        (
            Request::ScanFile {
                path: r"C:\Demo\a.exe".into(),
            },
            true,
        ),
    ]
}

fn encoded(request: &Request) -> Value {
    serde_json::to_value(Call {
        id: 7,
        request: request.clone(),
    })
    .unwrap()
}

fn name(value: &Value) -> String {
    match value {
        Value::String(name) => name.clone(),
        Value::Object(map) => map.keys().next().unwrap().clone(),
        other => panic!("{other}"),
    }
}

fn parse(text: &str) -> serde_json::Result<Call> {
    serde_json::from_str(text)
}

/// The variant names that the reader of `T` itself declares, taken from its error.
fn variants<T: serde::de::DeserializeOwned>() -> BTreeSet<String> {
    let error = serde_json::from_str::<T>(r#""?""#)
        .err()
        .unwrap()
        .to_string();
    error
        .split('`')
        .skip(3)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_list_of_these_tests_misses_no_request_and_no_setting() {
    let listed: BTreeSet<String> = all_requests()
        .iter()
        .map(|(request, _)| name(&encoded(request)["request"]))
        .collect();
    assert_eq!(listed, variants::<Request>());
    assert_eq!(variants::<Setting>().len(), 4);
}

#[test]
fn every_request_is_read_back() {
    for (request, _) in all_requests() {
        let text = encoded(&request).to_string();
        assert_eq!(parse(&text).unwrap(), Call { id: 7, request }, "{text}");
    }
}

#[test]
fn every_request_is_checked_with_both_roles() {
    for (request, admin) in all_requests() {
        assert_eq!(request.needs_administrator(), admin, "{request:?}");
        assert_eq!(authorize(&request, Caller::Administrator), Ok(()));
        let expected = if admin { Err(Refused) } else { Ok(()) };
        assert_eq!(authorize(&request, Caller::User), expected, "{request:?}");
    }
    assert_eq!(ErrorCode::from(Refused), ErrorCode::NotAuthorized);
}

/// Every copy of `value` with one field added to one of its objects.
fn with_an_extra_field(value: &Value) -> Vec<Value> {
    let Value::Object(map) = value else {
        return Vec::new();
    };
    let mut extra = map.clone();
    extra.insert("only_if".into(), json!(true));
    let mut all = vec![Value::Object(extra)];
    for (key, inner) in map {
        for changed in with_an_extra_field(inner) {
            let mut copy = map.clone();
            copy.insert(key.clone(), changed);
            all.push(Value::Object(copy));
        }
    }
    all
}

#[test]
fn an_unknown_field_anywhere_refuses_every_request() {
    for (request, _) in all_requests() {
        let mut value = encoded(&request);
        let mut hostile = with_an_extra_field(&value);
        // A request without content, written with one.
        if let Value::String(unit) = value["request"].clone() {
            value["request"] = json!({ unit: { "only_if": true } });
            hostile.push(value);
        }
        for value in hostile {
            let text = value.to_string();
            assert!(parse(&text).is_err(), "{text}");
        }
    }
}

/// Every way of writing `value` with one member of one of its objects repeated.
fn with_a_repeated_field(value: &Value) -> Vec<String> {
    let Value::Object(map) = value else {
        return Vec::new();
    };
    let member = |key: &String, value: &str| format!("{}:{value}", json!(key));
    let members: Vec<String> = map
        .iter()
        .map(|(key, inner)| member(key, &inner.to_string()))
        .collect();
    let mut all = Vec::new();
    for (position, (key, inner)) in map.iter().enumerate() {
        let mut repeated = members.clone();
        repeated.push(members[position].clone());
        all.push(format!("{{{}}}", repeated.join(",")));
        for changed in with_a_repeated_field(inner) {
            let mut copy = members.clone();
            copy[position] = member(key, &changed);
            all.push(format!("{{{}}}", copy.join(",")));
        }
    }
    all
}

#[test]
fn a_repeated_field_refuses_every_request() {
    for (request, _) in all_requests() {
        for text in with_a_repeated_field(&encoded(&request)) {
            assert!(parse(&text).is_err(), "{text}");
        }
    }
}

#[test]
fn text_after_the_request_and_damaged_requests_are_refused() {
    let good = r#"{"id":1,"request":"status"}"#;
    parse(good).unwrap();
    for text in [
        format!("{good}{good}"),
        format!("{good}x"),
        r#"{"request":"status"}"#.into(),
        r#"{"id":1}"#.into(),
        r#"{"id":-1,"request":"status"}"#.into(),
        r#"{"id":1,"request":"format_disk"}"#.into(),
        r#"{"id":1,"request":{"finding":{}}}"#.into(),
        r#"{"id":1,"request":{"finding":{"id":1},"status":null}}"#.into(),
        r#"{"id":1,"request":{"run_actions":{"finding":1,"revision":1,"actions":[4294967296]}}}"#
            .into(),
        format!(r#"{{"id":1,"request":{}"#, "[".repeat(100_000)),
    ] {
        assert!(parse(&text).is_err(), "{}", &text[..text.len().min(200)]);
    }
}

#[test]
fn a_page_limit_outside_its_range_is_refused() {
    assert_eq!(PageLimit::new(1).map(PageLimit::get), Some(1));
    assert_eq!(
        PageLimit::new(PageLimit::MAX).map(PageLimit::get),
        Some(PageLimit::MAX)
    );
    for limit in [0, PageLimit::MAX + 1, u32::MAX] {
        assert_eq!(PageLimit::new(limit), None);
        let text = format!(r#"{{"id":1,"request":{{"history":{{"limit":{limit}}}}}}}"#);
        assert!(parse(&text).is_err(), "{text}");
    }
    // The first page needs no cursor.
    parse(r#"{"id":1,"request":{"history":{"limit":5}}}"#).unwrap();
}

#[test]
fn the_identifier_of_a_user_does_not_show_in_a_log() {
    let who = Who {
        caller: Caller::User,
        user: Some(UserId::new("S-1-5-21-1-2-3-1001")),
    };
    let shown = format!("{who:?}");
    assert!(!shown.contains("S-1-5"), "{shown}");
    assert_eq!(Who::from(Caller::User).user, None);
}
