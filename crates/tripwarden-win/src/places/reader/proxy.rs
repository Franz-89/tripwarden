//! The proxy settings of `Internet Settings`, and the program on this PC that serves them.

use std::cell::OnceCell;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::ptr;

use tripwarden_core::{ProxySetting, UserScope, WinPath};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsFullyQualified, ComputerNameDnsHostname, GetComputerNameExW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::super::proxy::{Host, Listener, Values, addresses, host, in_force, serving};
use super::{Failures, Hive, key};
use crate::autostart::registry::{Key, Value};
use crate::collector::event_path;
use crate::places::Place;
use crate::watch::{Root, Target};

/// Longest value kept: the longest address a browser takes.
const MAX_VALUE_BYTES: usize = 32 * 1024;
const SETTINGS: &str = r"Microsoft\Windows\CurrentVersion\Internet Settings";
const POLICIES: &str = r"Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
/// The machine has its settings in the 64-bit view and in the 32-bit one.
const VIEWS: [&str; 2] = ["", r"\Wow6432Node"];

pub(super) fn read(
    hive: &Hive,
    known: &[ProxySetting],
    failures: &mut Failures,
) -> Vec<ProxySetting> {
    let machine = hive.scope == UserScope::Machine;
    // Set by the policy that makes the settings of the machine those of every user. When it
    // cannot be told, the failure keeps what was known.
    let Some(per_user) = per_user_settings(failures) else {
        return Vec::new();
    };
    if !machine && !per_user {
        return Vec::new();
    }
    let policy = values(hive, &[""], POLICIES, failures);
    let ordinary = match hive.scope {
        UserScope::Machine if per_user => Values::default(),
        UserScope::Machine => values(hive, &VIEWS, SETTINGS, failures),
        UserScope::User(_) => values(hive, &[""], SETTINGS, failures),
    };
    let listeners = OnceCell::new();
    let names = computer_names();
    let windows = hive.env.get("SystemRoot").unwrap_or_default();
    in_force(policy, ordinary)
        .into_iter()
        .map(|(kind, mut value)| {
            value.truncate(value.floor_char_boundary(MAX_VALUE_BYTES));
            let before = known
                .iter()
                .find(|before| before.kind == kind && before.value == value);
            let local_program = program(&addresses(kind, &value), &names, &windows, &listeners)
                // A proxy that is restarting is still served by the same program.
                .or_else(|| before.and_then(|before| before.local_program.clone()));
            ProxySetting {
                kind,
                value,
                local_program,
                scope: hive.scope.clone(),
            }
        })
        .collect()
}

/// The names under which this PC can be written.
fn computer_names() -> Vec<String> {
    let mut names = vec![std::env::var("COMPUTERNAME").unwrap_or_default()];
    for kind in [ComputerNameDnsHostname, ComputerNameDnsFullyQualified] {
        let mut name = [0u16; 512];
        let mut length = name.len() as u32;
        // SAFETY: `name` holds `length` units.
        if unsafe { GetComputerNameExW(kind, name.as_mut_ptr(), &mut length) } != 0 {
            names.extend(name.get(..length as usize).map(String::from_utf16_lossy));
        }
    }
    names
}

/// `None` when the system does not say.
fn per_user_settings(failures: &mut Failures) -> Option<bool> {
    let path = format!(r"SOFTWARE\{POLICIES}");
    let found = match Key::open(HKEY_LOCAL_MACHINE, &path) {
        Ok(Some(key)) => key.value("ProxySettingsPerUser"),
        Ok(None) => Ok(None),
        Err(code) => Err(code),
    };
    match found {
        Ok(value) => Some(value != Some(Value::Number(0))),
        Err(code) => {
            failures.add(&path, format!("Win32 error {code}"));
            None
        }
    }
}

/// The values of the first view that has each.
fn values(hive: &Hive, views: &[&str], below: &str, failures: &mut Failures) -> Values {
    let mut found = Values::default();
    for view in views {
        let path = format!(r"{}{view}\{below}", hive.software);
        read_values(hive.root, &path, &mut found, failures);
    }
    found
}

fn read_values(root: HKEY, path: &str, found: &mut Values, failures: &mut Failures) {
    let Some(key) = failures.open(root, path) else {
        return;
    };
    if let (None, Some(Value::Number(on))) =
        (found.enable, failures.value(&key, "ProxyEnable", path))
    {
        found.enable = Some(on);
    }
    for (name, into) in [
        ("ProxyServer", &mut found.server),
        ("AutoConfigURL", &mut found.script),
    ] {
        if into.is_none() {
            *into = failures.text(&key, name, path);
        }
    }
}

/// Whether an address can be this PC's: only then does the system let a socket be bound to it.
/// Nothing is sent. A link-local one needs its zone.
fn is_mine(address: IpAddr, zone: u32) -> bool {
    let address = match address {
        IpAddr::V4(address) => SocketAddr::from((address, 0)),
        IpAddr::V6(address) => SocketAddrV6::new(address, 0, 0, zone).into(),
    };
    UdpSocket::bind(address).is_ok()
}

fn here(name: &str, names: &[String]) -> Vec<IpAddr> {
    match host(name, names) {
        Host::ThisPc(addresses) => addresses,
        Host::Address(address, zone) if is_mine(address, zone) => vec![address],
        Host::Address(..) | Host::Elsewhere => Vec::new(),
    }
}

pub(super) fn points_here(setting: &ProxySetting) -> bool {
    let names = computer_names();
    addresses(setting.kind, &setting.value)
        .iter()
        .any(|(name, _)| !here(name, &names).is_empty())
}

/// The program that listens at one of `addresses` that is this PC's; one outside Windows
/// before one of Windows, which would be named to hide it.
fn program(
    addresses: &[(String, u16)],
    names: &[String],
    windows: &str,
    listeners: &OnceCell<Vec<Listener>>,
) -> Option<WinPath> {
    let mut of_windows = None;
    for (name, port) in addresses {
        let here = here(name, names);
        if here.is_empty() {
            continue;
        }
        let listeners = listeners.get_or_init(listening);
        let Some(program) = serving(listeners, &here, *port).and_then(image) else {
            continue;
        };
        if windows.is_empty() || !program.starts_with_folder(windows) {
            return Some(program);
        }
        of_windows.get_or_insert(program);
    }
    of_windows
}

fn image(pid: u32) -> Option<WinPath> {
    // SAFETY: the handle is closed once; `name` holds `length` units.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut name = vec![0u16; 32 * 1024];
        let mut length = name.len() as u32;
        let named = QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut length);
        CloseHandle(process);
        (named != 0).then(|| {
            // As the system names it: asking the disk for long names could hold this up for ever.
            event_path(String::from_utf16_lossy(&name[..length as usize]))
        })
    }
}

/// The table of the listening sockets of one address family, as 32-bit words.
fn table(family: u16) -> Vec<u32> {
    let mut size = 0;
    let mut table: Vec<u32> = Vec::new();
    // Grown until it fits: connections open meanwhile.
    for _ in 0..8 {
        // SAFETY: the buffer holds `size` bytes, or is null when there are none.
        let status = unsafe {
            let buffer = if table.is_empty() {
                ptr::null_mut()
            } else {
                table.as_mut_ptr().cast()
            };
            GetExtendedTcpTable(
                buffer,
                &mut size,
                0,
                u32::from(family),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match status {
            NO_ERROR if !table.is_empty() => return table,
            NO_ERROR | ERROR_INSUFFICIENT_BUFFER => {
                table = vec![0; (size as usize).div_ceil(4).max(1)];
                size = (table.len() * 4) as u32;
            }
            _ => break,
        }
    }
    Vec::new()
}

/// The rows of a table: a count, then that many rows of words.
fn rows<T: Copy>(table: &[u32]) -> impl Iterator<Item = T> + '_ {
    let words = size_of::<T>() / 4;
    let count = table.first().map_or(0, |&count| count as usize);
    table
        .get(1..)
        .unwrap_or_default()
        .chunks_exact(words)
        .take(count)
        // SAFETY: a row is made of 32-bit words and bytes only, and the chunk is as long.
        .map(|row| unsafe { row.as_ptr().cast::<T>().read_unaligned() })
}

/// The port is in the first two bytes, in network order.
fn port(word: u32) -> u16 {
    let [high, low, ..] = word.to_le_bytes();
    u16::from_be_bytes([high, low])
}

fn listening() -> Vec<Listener> {
    let four = table(AF_INET);
    let four = rows::<MIB_TCPROW_OWNER_PID>(&four).map(|row| Listener {
        address: Ipv4Addr::from(row.dwLocalAddr.to_le_bytes()).into(),
        port: port(row.dwLocalPort),
        pid: row.dwOwningPid,
    });
    let six = table(AF_INET6);
    let six = rows::<MIB_TCP6ROW_OWNER_PID>(&six).map(|row| Listener {
        address: Ipv6Addr::from(row.ucLocalAddr).into(),
        port: port(row.dwLocalPort),
        pid: row.dwOwningPid,
    });
    four.chain(six).collect()
}

pub(super) fn targets(root: Root, software: &str) -> Vec<(Place, Target)> {
    let views = match root {
        Root::Machine => &VIEWS[..],
        _ => &VIEWS[..1],
    };
    views
        .iter()
        .map(|view| format!(r"{software}{view}\{SETTINGS}"))
        .chain([format!(r"{software}\{POLICIES}")])
        .map(|path| (Place::Proxy, key(root, &path, false)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use tripwarden_core::ProxyKind;

    use super::*;

    #[test]
    fn the_program_listening_at_a_local_address_is_found() {
        let socket = TcpListener::bind("127.0.0.1:0").expect("listen");
        let port = socket.local_addr().expect("address").port();
        let value = format!("localhost:{port}");
        let found = |value: &str| {
            let addresses = addresses(ProxyKind::Server, value);
            program(&addresses, &[], "", &OnceCell::new())
        };
        let first = found(&value).expect("this program listens");
        let this = std::env::current_exe().expect("this program");
        let this = this.file_name().expect("name").to_string_lossy();
        assert_eq!(first.file_name(), Some(this.as_ref()));
        // The table of IPv6 has rows of another size.
        let six = TcpListener::bind("[::1]:0").expect("listen");
        let value = format!("[::1]:{}", six.local_addr().expect("address").port());
        assert!(found(&value).is_some());
        assert_eq!(found(&format!("192.0.2.1:{port}")), None);
    }
}
