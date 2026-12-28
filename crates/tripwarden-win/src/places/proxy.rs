//! The proxy settings of Windows: which are in force, and which point to this PC.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tripwarden_core::ProxyKind;

/// Most addresses of one setting looked at, those that browsers use first.
const MAX_ADDRESSES: usize = 32;

/// What one key of `Internet Settings` holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Values {
    pub enable: Option<u32>,
    pub server: Option<String>,
    pub script: Option<String>,
}

/// The settings in force: what the policy key says comes before the ordinary key. A server
/// counts while it is enabled, a script whenever it is there.
pub(super) fn in_force(policy: Values, ordinary: Values) -> Vec<(ProxyKind, String)> {
    let given = |text: Option<String>| text.filter(|text| !text.trim().is_empty());
    let enabled = policy.enable.or(ordinary.enable).is_some_and(|on| on != 0);
    let server = given(policy.server)
        .or(given(ordinary.server))
        .filter(|_| enabled);
    let script = given(policy.script).or(given(ordinary.script));
    [(ProxyKind::Server, server), (ProxyKind::Script, script)]
        .into_iter()
        .filter_map(|(kind, value)| Some((kind, value?)))
        .collect()
}

/// The hosts and ports a setting sends traffic to: `host:port` or a list `protocol=host:port`
/// for a server, the address of a script. A script in a file has none.
pub(super) fn addresses(kind: ProxyKind, value: &str) -> Vec<(String, u16)> {
    match kind {
        ProxyKind::Server => server_addresses(value),
        ProxyKind::Script => {
            let value = value.trim();
            let Some((scheme, rest)) = value.split_once("://") else {
                return Vec::new();
            };
            let port = match scheme.to_ascii_lowercase().as_str() {
                "http" => 80,
                "https" => 443,
                _ => return Vec::new(),
            };
            address(rest, port).into_iter().collect()
        }
    }
}

/// The addresses of a list, those of web pages before the others, however many of the others
/// stand in front of them.
fn server_addresses(value: &str) -> Vec<(String, u16)> {
    let mut items: Vec<(bool, &str)> = value
        .split([';', ' ', '\t'])
        .map(|item| match item.split_once('=') {
            Some((protocol, address)) => {
                let web = ["http", "https", "socks"];
                let web = web.iter().any(|w| protocol.eq_ignore_ascii_case(w));
                (!web, address)
            }
            None => (false, item),
        })
        .collect();
    items.sort_by_key(|&(other, _)| other);
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter_map(|(_, item)| {
            let item = item.split_once("://").map_or(item, |(_, rest)| rest);
            address(item, 80)
        })
        .filter(|address| seen.insert(address.clone()))
        .take(MAX_ADDRESSES)
        .collect()
}

/// The host and port at the start of `text`, which may go on with a path.
fn address(text: &str, default: u16) -> Option<(String, u16)> {
    let end = text.find(['/', '\\', '?', '#']).unwrap_or(text.len());
    let text = &text[..end];
    let text = text.rsplit_once('@').map_or(text, |(_, host)| host).trim();
    let (host, port) = if let Some(bracketed) = text.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']')?;
        (host, rest.strip_prefix(':'))
    } else {
        match text.rsplit_once(':') {
            // More than one colon without brackets is a bare IPv6 address.
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            _ => (text, None),
        }
    };
    let port = match port {
        Some(port) => port.parse().ok()?,
        None => default,
    };
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

/// The forms of an IPv4 address that Windows takes: one to four numbers, each decimal, octal
/// with a leading 0 or hexadecimal with `0x`, the last filling what is left.
pub(super) fn loose_ipv4(text: &str) -> Option<Ipv4Addr> {
    let numbers: Vec<u32> = text
        .split('.')
        .take(5)
        .map(|part| {
            let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
            let (digits, radix) = match hex {
                Some(digits) => (digits, 16),
                None if part.len() > 1 && part.starts_with('0') => (&part[1..], 8),
                None => (part, 10),
            };
            let plain = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
            plain.then(|| u32::from_str_radix(digits, radix).ok())?
        })
        .collect::<Option<_>>()?;
    let (&last, leading) = numbers.split_last()?;
    if leading.len() > 3 || leading.iter().any(|&number| number > 255) {
        return None;
    }
    if u64::from(last) >= 1_u64 << (32 - 8 * leading.len()) {
        return None;
    }
    let high = leading
        .iter()
        .enumerate()
        .fold(0, |high, (at, &number)| high | number << (24 - 8 * at));
    Some(Ipv4Addr::from(high | last))
}

/// Where a host is, as far as its spelling says.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Host {
    /// This PC by name or by a loopback or null address: at one of these.
    ThisPc(Vec<IpAddr>),
    /// An address that may be one of this PC's, with the zone of a link-local one.
    Address(IpAddr, u32),
    Elsewhere,
}

/// `names` are those of this PC.
pub(super) fn host(text: &str, names: &[String]) -> Host {
    let (text, zone) = text.split_once('%').unwrap_or((text, ""));
    // In the address of a page the sign is written `%25`.
    let zone = zone
        .strip_prefix("25")
        .filter(|z| !z.is_empty())
        .unwrap_or(zone);
    let zone = zone.parse().unwrap_or(0);
    let text = text.trim_end_matches('.').to_lowercase();
    let loopback = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    if text == "localhost"
        || text == "loopback"
        || text.ends_with(".localhost")
        || names
            .iter()
            .any(|name| !name.is_empty() && text == name.to_lowercase())
    {
        return Host::ThisPc(loopback.to_vec());
    }
    let address = text
        .parse::<IpAddr>()
        .ok()
        .or_else(|| loose_ipv4(&text).map(IpAddr::V4))
        .map(|address| address.to_canonical());
    match address {
        Some(address) if address.is_unspecified() => Host::ThisPc(loopback.to_vec()),
        Some(address) if address.is_loopback() => Host::ThisPc(vec![address]),
        Some(address) => Host::Address(address, zone),
        None => Host::Elsewhere,
    }
}

/// A program that waits for connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Listener {
    pub address: IpAddr,
    pub port: u16,
    pub pid: u32,
}

/// The process that would take a connection to `port` of one of `addresses`: one that waits on
/// that very address before one that waits on every address.
pub(super) fn serving(listeners: &[Listener], addresses: &[IpAddr], port: u16) -> Option<u32> {
    let on_port = || listeners.iter().filter(|listener| listener.port == port);
    addresses
        .iter()
        .find_map(|address| on_port().find(|l| l.address.to_canonical() == *address))
        .or_else(|| {
            // `::` takes IPv4 too unless the program says otherwise.
            on_port().find(|listener| listener.address.is_unspecified())
        })
        .map(|listener| listener.pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(enable: Option<u32>, server: &str, script: &str) -> Values {
        Values {
            enable,
            server: Some(server.to_owned()).filter(|t| !t.is_empty()),
            script: Some(script.to_owned()).filter(|t| !t.is_empty()),
        }
    }

    #[test]
    fn a_policy_comes_before_the_ordinary_setting() {
        let ordinary = values(Some(1), "a:1", "http://x/p.pac");
        assert_eq!(
            in_force(Values::default(), ordinary.clone()),
            [
                (ProxyKind::Server, "a:1".to_owned()),
                (ProxyKind::Script, "http://x/p.pac".to_owned())
            ]
        );
        let policy = values(Some(0), "b:2", "");
        assert_eq!(
            in_force(policy, ordinary),
            [(ProxyKind::Script, "http://x/p.pac".to_owned())]
        );
        assert_eq!(in_force(Values::default(), values(None, "a:1", " ")), []);
    }

    #[test]
    fn the_addresses_of_a_setting() {
        let server = |value| addresses(ProxyKind::Server, value);
        let to = |host: &str, port| (host.to_owned(), port);
        assert_eq!(server("127.0.0.1:8080"), [to("127.0.0.1", 8080)]);
        assert_eq!(
            server("http=http://a:1/;https=[::1]:2; socks=b"),
            [to("a", 1), to("::1", 2), to("b", 80)]
        );
        assert_eq!(server("::1"), [to("::1", 80)]);
        assert_eq!(server("a:99999;=;[::1;:5"), []);
        let many: String = (0..100).map(|port| format!("a:{port};")).collect();
        assert_eq!(server(&many).len(), MAX_ADDRESSES);
        let script = |value| addresses(ProxyKind::Script, value);
        assert_eq!(
            script("HTTP://u:p@localhost:81/a.pac?x=/"),
            [to("localhost", 81)]
        );
        assert_eq!(script("https://h/p"), [to("h", 443)]);
        assert_eq!(script(r"file://C:\p.pac"), []);
        assert_eq!(script(r"C:\p.pac"), []);
    }

    #[test]
    fn every_spelling_of_this_pc() {
        let this = [
            "localhost",
            "LocalHost.",
            "a.localhost",
            "MYPC",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            "0177.0.0.01",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "0",
            "::",
            "loopback",
            "mypc.example.lan.",
        ];
        let names = ["MyPc".to_owned(), "MyPc.example.lan".to_owned()];
        for text in this {
            assert!(matches!(host(text, &names), Host::ThisPc(_)), "{text}");
        }
        assert!(matches!(host("192.168.1.2", &[]), Host::Address(_, 0)));
        assert!(matches!(host("fe80::1%12", &[]), Host::Address(_, 12)));
        assert!(matches!(host("fe80::1%2512", &[]), Host::Address(_, 12)));
        for text in ["proxy.example.com", "1.2.3.4.5", "256.1.1.1.", "+1", ""] {
            assert_eq!(host(text, &[]), Host::Elsewhere, "{text}");
        }
    }

    #[test]
    fn the_listener_of_the_exact_address_wins() {
        let listener = |address: &str, port, pid| Listener {
            address: address.parse().expect("address"),
            port,
            pid,
        };
        let listeners = [
            listener("0.0.0.0", 8080, 1),
            listener("127.0.0.1", 8080, 2),
            listener("192.168.0.2", 80, 3),
        ];
        let loopback = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        assert_eq!(serving(&listeners, &loopback, 8080), Some(2));
        assert_eq!(serving(&listeners[..1], &loopback, 8080), Some(1));
        assert_eq!(serving(&listeners, &loopback, 80), None);
    }

    #[test]
    fn the_addresses_browsers_use_come_first() {
        let value = format!("{}https=b:2", "ftp=a:1;".repeat(100));
        assert_eq!(
            addresses(ProxyKind::Server, &value),
            [("b".to_owned(), 2), ("a".to_owned(), 1)]
        );
    }
}
