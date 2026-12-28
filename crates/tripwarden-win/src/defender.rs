//! Microsoft Defender: its detections, its exclusions and whether it is on. Nothing is changed.

use std::collections::{HashSet, VecDeque};

use tripwarden_core::EventKind;

use crate::event_log::LogRecord;

/// The log of Defender.
pub const CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";
/// Something was detected, or an action was taken on a detection.
pub const DETECTION_IDS: [u32; 2] = [1116, 1117];
/// Real-time protection was turned on or off, or the configuration changed: only a signal to read
/// the state and the exclusions again. Without the first, off after on could be missed.
pub const CHANGE_IDS: [u32; 3] = [5000, 5001, 5007];

/// Longest detection id; Defender writes a GUID.
const MAX_ID_BYTES: usize = 128;

/// The id of the detection in `record` and the event to report for it, once per id: the
/// caller keeps the ids in a [`SeenDetections`].
pub fn detection(record: &LogRecord) -> Option<(String, EventKind)> {
    if !DETECTION_IDS.contains(&record.id) {
        return None;
    }
    let id = record.field("Detection ID")?;
    let threat = record.field("Threat Name")?;
    if id.is_empty() || id.len() > MAX_ID_BYTES || threat.is_empty() {
        return None;
    }
    let target = record.field("Path").and_then(first_file);
    let kind = EventKind::DefenderDetection {
        threat: threat.to_owned(),
        target,
    };
    Some((id.to_ascii_uppercase(), kind))
}

/// The entries of a `Path` field, as `(kind, value)`. They are separated by a `;` followed by
/// `kind:_`; a `;` followed by anything else belongs to the value, since no file name holds a
/// colon there.
fn entries(path: &str) -> impl Iterator<Item = (&str, &str)> {
    let kind = |text: &str| {
        let end = text.find(|c: char| !c.is_ascii_alphabetic())?;
        (end >= 2 && text[end..].starts_with(":_")).then_some(end)
    };
    let mut starts: Vec<(usize, usize)> = Vec::new();
    for at in std::iter::once(0).chain(path.match_indices(';').map(|(at, _)| at + 1)) {
        let rest = &path[at..];
        let start = at + rest.len() - rest.trim_start_matches(' ').len();
        if kind(&path[start..]).is_some() {
            starts.push((at, start));
        }
    }
    let ends: Vec<usize> = starts
        .iter()
        .skip(1)
        .map(|&(at, _)| at - 1)
        .chain(std::iter::once(path.len()))
        .collect();
    starts
        .into_iter()
        .zip(ends)
        .filter_map(move |((_, start), end)| path[start..end].split_once(":_"))
}

/// The first file of a `Path` field that can be told for sure, `None` when there is none.
fn first_file(path: &str) -> Option<String> {
    for (kind, value) in entries(path) {
        match kind.to_ascii_lowercase().as_str() {
            "file" | "containerfile" | "webfile" => {
                if let Some(path) = file_path(value) {
                    return Some(path);
                }
            }
            // Free text: what follows it cannot be trusted to be another entry.
            "cmdline" | "amsi" => return None,
            _ => {}
        }
    }
    None
}

/// The file on disk named by a file entry.
fn file_path(value: &str) -> Option<String> {
    // Neither character can be in a file name: after `->` comes a member of an archive, after
    // `|` an address.
    let path = value.split("->").next()?.split('|').next()?.trim_end();
    let rest = path.strip_prefix(r"\\?\").unwrap_or(path);
    let drive = matches!(rest.as_bytes(), [d, b':', b'\\', _, ..] if d.is_ascii_alphabetic());
    let share = !drive && path.starts_with(r"\\") && path.len() > 2;
    let tail = if drive { &rest[2..] } else { rest };
    let invalid = |c: char| c.is_control() || matches!(c, '<' | '>' | '"' | '*' | '?');
    // `:\` further on means that two paths ran together.
    ((drive || share) && !tail.contains(invalid) && !tail.contains(r":\")).then(|| path.to_owned())
}

/// The detection ids already reported, forgetting the oldest when full.
pub struct SeenDetections {
    ids: HashSet<String>,
    order: VecDeque<String>,
    capacity: usize,
}

impl Default for SeenDetections {
    /// Room for far more detections than 30 days bring.
    fn default() -> Self {
        Self::with_capacity(10_000)
    }
}

impl SeenDetections {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            ids: HashSet::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Calls `send` for an `id` not known yet, and remembers it when `send` accepts it.
    pub fn once(&mut self, id: &str, send: impl FnOnce() -> bool) {
        if !self.ids.contains(id) && send() {
            self.insert(id);
        }
    }

    /// Remembers `id`; `true` when it was not known.
    pub fn insert(&mut self, id: &str) -> bool {
        if self.ids.contains(id) {
            return false;
        }
        if self.order.len() == self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.ids.remove(&oldest);
        }
        self.ids.insert(id.to_owned());
        self.order.push_back(id.to_owned());
        true
    }
}

#[cfg(windows)]
pub(crate) use system::{DEFENDER_KEY, POLICY_KEY};
#[cfg(windows)]
pub use system::{Exclusions, defender_state, exclusions, read_exclusions};

/// One antivirus registered in the Windows Security Center.
#[cfg(any(windows, test))]
struct Product {
    guid: Option<String>,
    name: Option<String>,
    /// `None` when its state could not be read.
    on: Option<bool>,
}

#[cfg(any(windows, test))]
impl Product {
    fn is_defender(&self) -> bool {
        const GUID: &str = "{D68DDC3A-831F-4FAE-9E44-DA132C1ACF46}";
        const NAMES: [&str; 4] = [
            "Windows Defender",
            "Windows Defender Antivirus",
            "Microsoft Defender",
            "Microsoft Defender Antivirus",
        ];
        self.guid
            .as_deref()
            .is_some_and(|guid| guid.eq_ignore_ascii_case(GUID))
            || self
                .name
                .as_deref()
                .is_some_and(|name| NAMES.iter().any(|n| name.eq_ignore_ascii_case(n)))
    }
}

/// Whether Defender is on, and whether another antivirus is.
#[cfg(any(windows, test))]
fn summarize(products: &[Product]) -> Option<(bool, Option<bool>)> {
    let (defender, others): (Vec<&Product>, Vec<&Product>) =
        products.iter().partition(|p| p.is_defender());
    let replaced = if others.iter().any(|p| p.on == Some(true)) {
        Some(true)
    } else {
        others.iter().all(|p| p.on == Some(false)).then_some(false)
    };
    if defender.iter().any(|p| p.on == Some(true)) {
        Some((true, replaced))
    } else if !defender.is_empty() && defender.iter().all(|p| p.on == Some(false)) {
        Some((false, replaced))
    } else {
        // Not listed: it is off for sure only when another one took its place.
        (defender.is_empty() && replaced == Some(true)).then_some((false, replaced))
    }
}

#[cfg(windows)]
mod system {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use tripwarden_core::ExclusionKind;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, SysStringLen};
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE};
    use windows_sys::core::{BSTR, GUID, HRESULT};

    use super::{Product, summarize};
    use crate::autostart::com::{Com, Interface, Text};
    use crate::autostart::registry::{Key, Value};
    use crate::event_log::LogReadError;

    /// The keys of Defender on this PC and of the policy for it: changes below them matter.
    pub(crate) const DEFENDER_KEY: &str = r"SOFTWARE\Microsoft\Windows Defender";
    pub(crate) const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";

    /// The exclusions of Defender.
    #[derive(Debug, Default)]
    pub struct Exclusions {
        /// Each one once, whether set by the user, by policy or both.
        pub entries: Vec<(ExclusionKind, String)>,
        /// Exclusions of other kinds, such as addresses, which the events cannot describe.
        pub ignored: u64,
    }

    fn registry_error(code: u32) -> LogReadError {
        match code {
            ERROR_ACCESS_DENIED => LogReadError::AccessDenied,
            code => LogReadError::Os(code),
        }
    }

    /// The exclusions set on this PC, also by policy.
    pub fn exclusions() -> Result<Vec<(ExclusionKind, String)>, LogReadError> {
        Ok(read_exclusions()?.entries)
    }

    /// Like [`exclusions`], also counting those of kinds it leaves out.
    pub fn read_exclusions() -> Result<Exclusions, LogReadError> {
        read_exclusions_in(HKEY_LOCAL_MACHINE, DEFENDER_KEY, POLICY_KEY)
    }

    /// The exclusions below the local and the policy key of Defender.
    fn read_exclusions_in(
        root: HKEY,
        local: &str,
        policy: &str,
    ) -> Result<Exclusions, LogReadError> {
        let mut found = Exclusions::default();
        let mut seen = HashSet::new();
        // The policy can make the exclusions set on this PC count for nothing.
        let merge_disabled = match Key::open(root, policy).map_err(registry_error)? {
            Some(key) => key
                .value("DisableLocalAdminMerge")
                .map_err(registry_error)?,
            None => None,
        } == Some(Value::Number(1));
        let paths = [local, policy].map(|key| format!(r"{key}\Exclusions"));
        for path in &paths[usize::from(merge_disabled)..] {
            let Some(key) = Key::open(root, path).map_err(registry_error)? else {
                continue;
            };
            for subkey in key.subkeys().map_err(registry_error)? {
                let kind = match subkey.to_ascii_lowercase().as_str() {
                    "paths" => Some(ExclusionKind::Path),
                    "extensions" => Some(ExclusionKind::Extension),
                    "processes" => Some(ExclusionKind::Process),
                    _ => None,
                };
                let Some(values) = Key::open(key.0, &subkey).map_err(registry_error)? else {
                    continue;
                };
                for (name, _) in values.values().map_err(registry_error)? {
                    match kind {
                        _ if name.is_empty() => {}
                        None => found.ignored += 1,
                        Some(kind) => {
                            if seen.insert((kind, name.to_lowercase())) {
                                found.entries.push((kind, name));
                            }
                        }
                    }
                }
            }
        }
        Ok(found)
    }

    const CLSID_PRODUCT_LIST: GUID = GUID::from_u128(0x17072f7b_9abe_4a74_a261_1eb76b55107a);
    const IID_PRODUCT_LIST: GUID = GUID::from_u128(0x722a338c_6e8e_4e72_ac27_1417fb0c81c2);
    const PROVIDER_ANTIVIRUS: u32 = 4;
    const PRODUCT_STATE_ON: i32 = 0;
    // Positions in the method tables; `IUnknown` and `IDispatch` take the first seven.
    const LIST_INITIALIZE: usize = 7;
    const LIST_COUNT: usize = 8;
    const LIST_ITEM: usize = 9;
    const PRODUCT_NAME: usize = 7;
    const PRODUCT_STATE: usize = 8;
    const PRODUCT_GUID: usize = 12;
    /// Far more antivirus programs than a PC can have.
    const MAX_PRODUCTS: i32 = 64;
    /// The longest the Security Center may take.
    const LIMIT: Duration = Duration::from_secs(8);

    /// A string property of a product.
    fn string(product: &Interface, index: usize) -> Option<String> {
        let mut value: BSTR = std::ptr::null();
        // SAFETY: the property getters of `IWscProduct` at these positions return a `BSTR`.
        let status = unsafe {
            let get: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT =
                product.method(index);
            get(product.0, &mut value)
        };
        // Owned at once, so that it is freed; null is allowed.
        let value = Text(value);
        if status < 0 || value.0.is_null() {
            return None;
        }
        // SAFETY: a `BSTR` returned by the call, read with its own length.
        let units = unsafe { std::slice::from_raw_parts(value.0, SysStringLen(value.0) as usize) };
        Some(String::from_utf16_lossy(units))
    }

    fn products() -> Result<Vec<Product>, HRESULT> {
        let _com = Com::start();
        let list = Interface::create(&CLSID_PRODUCT_LIST, &IID_PRODUCT_LIST)?;
        let mut count = 0;
        // SAFETY: `IWSCProductList::Initialize` and `get_Count`.
        let status = unsafe {
            let initialize: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
                list.method(LIST_INITIALIZE);
            let status = initialize(list.0, PROVIDER_ANTIVIRUS);
            if status < 0 {
                return Err(status);
            }
            let get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                list.method(LIST_COUNT);
            get_count(list.0, &mut count)
        };
        if status < 0 {
            return Err(status);
        }
        let mut products = Vec::new();
        for index in 0..count.clamp(0, MAX_PRODUCTS) as u32 {
            let mut pointer = std::ptr::null_mut();
            // SAFETY: `IWSCProductList::get_Item` with an index below the count.
            let status = unsafe {
                let get_item: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *mut *mut c_void,
                ) -> HRESULT = list.method(LIST_ITEM);
                get_item(list.0, index, &mut pointer)
            };
            let product = Interface::take(status, pointer)?;
            let mut state = 0;
            // SAFETY: `IWscProduct::get_ProductState` returns a 32-bit enumeration.
            let status = unsafe {
                let get_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT =
                    product.method(PRODUCT_STATE);
                get_state(product.0, &mut state)
            };
            products.push(Product {
                guid: string(&product, PRODUCT_GUID),
                name: string(&product, PRODUCT_NAME),
                on: (status >= 0).then_some(state == PRODUCT_STATE_ON),
            });
        }
        Ok(products)
    }

    /// Whether Defender is on and whether another antivirus is (`None` when unknown), from the
    /// Windows Security Center; `None` when it does not answer.
    pub fn defender_state() -> Option<(bool, Option<bool>)> {
        // A stuck Security Center holds one thread, not one more at every call.
        static ASKING: AtomicBool = AtomicBool::new(false);
        if ASKING.swap(true, Ordering::AcqRel) {
            return None;
        }
        let (sender, receiver) = mpsc::channel();
        let spawned = thread::Builder::new()
            .name("tripwarden-wsc".to_owned())
            .spawn(move || {
                let found = products();
                ASKING.store(false, Ordering::Release);
                let _ = sender.send(found);
            });
        if spawned.is_err() {
            ASKING.store(false, Ordering::Release);
            return None;
        }
        summarize(&receiver.recv_timeout(LIMIT).ok()?.ok()?)
    }

    #[cfg(test)]
    mod tests {
        use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

        use super::*;
        use crate::watch::system_tests::TestKey;

        #[test]
        fn local_exclusions_do_not_count_when_the_policy_says_so() {
            let key = TestKey::new();
            key.create(r"\local\Exclusions\Paths");
            key.create(r"\policy\Exclusions\Paths");
            key.below(r"\local\Exclusions\Paths")
                .set_and_keep("C:\\local", "0");
            key.below(r"\policy\Exclusions\Paths")
                .set_and_keep("C:\\policy", "0");
            let read = || {
                let local = format!(r"{}\local", key.0);
                let policy = format!(r"{}\policy", key.0);
                let found = read_exclusions_in(HKEY_CURRENT_USER, &local, &policy);
                let mut values: Vec<String> = found
                    .expect("read")
                    .entries
                    .into_iter()
                    .map(|e| e.1)
                    .collect();
                values.sort();
                values
            };
            assert_eq!(read(), [r"C:\local", r"C:\policy"]);
            key.below(r"\policy")
                .set_number_and_keep("DisableLocalAdminMerge", 1);
            assert_eq!(read(), [r"C:\policy"]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn product(name: &str, on: Option<bool>) -> Product {
        Product {
            guid: None,
            name: Some(name.to_owned()),
            on,
        }
    }

    #[test]
    fn defender_is_known_by_guid_or_name() {
        let mut by_guid = product("Localized", Some(true));
        by_guid.guid = Some("{d68ddc3a-831f-4fae-9e44-da132c1acf46}".to_owned());
        assert!(by_guid.is_defender());
        assert!(product("microsoft defender antivirus", None).is_defender());
        assert!(!product("Defender Pro", None).is_defender());
    }

    #[test]
    fn state_of_defender_and_of_the_others() {
        let defender = |on| product("Windows Defender", on);
        let other = |on| product("Invented AV", on);
        for (products, expected) in [
            (vec![defender(Some(true))], Some((true, Some(false)))),
            (vec![defender(Some(false))], Some((false, Some(false)))),
            (
                vec![defender(Some(false)), other(Some(true))],
                Some((false, Some(true))),
            ),
            (
                vec![defender(Some(false)), other(Some(false))],
                Some((false, Some(false))),
            ),
            (
                vec![defender(Some(false)), other(None)],
                Some((false, None)),
            ),
            (
                vec![defender(Some(true)), other(None), other(Some(true))],
                Some((true, Some(true))),
            ),
            (vec![other(Some(true))], Some((false, Some(true)))),
            (vec![other(Some(false))], None),
            (vec![defender(None)], None),
            (vec![], None),
        ] {
            assert_eq!(summarize(&products), expected);
        }
    }
}
