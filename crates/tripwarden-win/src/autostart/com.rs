//! The few COM interfaces the inventory needs, called through their method tables because
//! `windows-sys` does not describe them.

use crate::winpath::patience;
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr;
use std::time::Instant;

use windows_sys::Win32::Foundation::{SysAllocStringLen, SysFreeString, SysStringLen};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE, STGM_READ,
};
use windows_sys::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayPutElement};
use windows_sys::Win32::System::Variant::{
    VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_I4, VariantClear,
};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR, PWSTR};

pub(crate) const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_c000_000000000046);
pub(crate) const IID_SHELL_LINK: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
const IID_PERSIST_FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_c000_000000000046);
const CLSID_WBEM_LOCATOR: GUID = GUID::from_u128(0x4590f811_1d3a_11d0_891f_00aa004b2e24);
const IID_WBEM_LOCATOR: GUID = GUID::from_u128(0xdc12a687_737f_11cf_884d_00aa004b2e24);

// Positions in the method tables; `IUnknown` takes the first three.
const QUERY_INTERFACE: usize = 0;
const RELEASE: usize = 2;
const SHELL_LINK_GET_PATH: usize = 3;
const SHELL_LINK_GET_ARGUMENTS: usize = 10;
const PERSIST_FILE_LOAD: usize = 5;
const LOCATOR_CONNECT_SERVER: usize = 3;
const SERVICES_EXEC_QUERY: usize = 20;
const ENUMERATOR_NEXT: usize = 4;
const CLASS_OBJECT_GET: usize = 4;
const CLASS_OBJECT_PUT: usize = 5;
const CLASS_OBJECT_SPAWN_INSTANCE: usize = 15;
const CLASS_OBJECT_GET_METHOD: usize = 19;
const SERVICES_GET_OBJECT: usize = 6;
const SERVICES_PUT_INSTANCE: usize = 14;
const SERVICES_DELETE_INSTANCE: usize = 16;
const SERVICES_EXEC_METHOD: usize = 24;

/// Do not expand the variables stored in a shortcut.
const SLGP_RAWPATH: u32 = 4;
/// Return at once and do not keep what was already read.
const WBEM_FLAGS: i32 = 0x10 | 0x20;
const WBEM_S_FALSE: HRESULT = 1;
const WBEM_S_TIMEDOUT: HRESULT = 0x40004;
const RPC_C_AUTHN_WINNT: u32 = 10;
const RPC_C_AUTHZ_NONE: u32 = 0;
/// Longest path or argument string read from a shortcut.
const SHORTCUT_UNITS: usize = 32 * 1024;

/// COM started on the current thread until dropped.
pub(crate) struct Com(bool);

impl Com {
    pub(crate) fn start() -> Self {
        // SAFETY: a matching `CoUninitialize` follows in `drop` when this succeeds. It fails
        // when the caller already chose another model, which works too.
        let status = unsafe { CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32) };
        Self(status >= 0)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: balances the successful `CoInitializeEx` of this thread.
            unsafe { CoUninitialize() };
        }
    }
}

pub(crate) fn check(status: HRESULT) -> Result<(), HRESULT> {
    if status < 0 { Err(status) } else { Ok(()) }
}

/// An owned COM interface pointer, released on drop.
pub(crate) struct Interface(pub(crate) *mut c_void);

impl Drop for Interface {
    fn drop(&mut self) {
        // SAFETY: every COM interface starts with `IUnknown`; this releases the one reference
        // held.
        unsafe {
            let release: unsafe extern "system" fn(*mut c_void) -> u32 = self.method(RELEASE);
            release(self.0);
        }
    }
}

impl Interface {
    /// Takes ownership of the pointer returned by a successful call.
    pub(crate) fn take(status: HRESULT, pointer: *mut c_void) -> Result<Self, HRESULT> {
        check(status)?;
        if pointer.is_null() {
            // E_POINTER
            return Err(0x8000_4003_u32 as HRESULT);
        }
        Ok(Self(pointer))
    }

    /// The method at `index`.
    ///
    /// # Safety
    /// `F` must be the function pointer type of that method of this interface.
    pub(crate) unsafe fn method<F: Copy>(&self, index: usize) -> F {
        // SAFETY: a COM pointer points to a pointer to the method table, which has a method
        // at `index`; the caller guarantees its type.
        unsafe {
            let table = *self.0.cast::<*const *const c_void>();
            std::mem::transmute_copy::<*const c_void, F>(&*table.add(index))
        }
    }

    pub(crate) fn create(class: &GUID, id: &GUID) -> Result<Self, HRESULT> {
        let mut pointer = ptr::null_mut();
        // SAFETY: `class` and `id` are valid and `pointer` receives the interface.
        let status = unsafe {
            CoCreateInstance(
                class,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                id,
                &mut pointer,
            )
        };
        Self::take(status, pointer)
    }

    pub(crate) fn query(&self, id: &GUID) -> Result<Self, HRESULT> {
        let mut pointer = ptr::null_mut();
        // SAFETY: `QueryInterface` has this signature on every interface.
        let status = unsafe {
            let query: unsafe extern "system" fn(
                *mut c_void,
                *const GUID,
                *mut *mut c_void,
            ) -> HRESULT = self.method(QUERY_INTERFACE);
            query(self.0, id, &mut pointer)
        };
        Self::take(status, pointer)
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn until_nul(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// The program and arguments of a shortcut, as stored: nothing is shown to the user and a
/// moved program is not searched for. `None` when unreadable or not pointing to a file.
pub(super) fn read_shortcut(path: &Path) -> Option<(String, String)> {
    let link = Interface::create(&CLSID_SHELL_LINK, &IID_SHELL_LINK).ok()?;
    let file = link.query(&IID_PERSIST_FILE).ok()?;
    let path = wide(path);
    // It opens the file, which another program may hold up.
    patience::bounded(|| {
        // SAFETY: `IPersistFile::Load` with a NUL-terminated path.
        let status = unsafe {
            let load: unsafe extern "system" fn(*mut c_void, PCWSTR, u32) -> HRESULT =
                file.method(PERSIST_FILE_LOAD);
            load(file.0, path.as_ptr(), STGM_READ)
        };
        check(status).map_err(|_| io::Error::other("the shortcut cannot be loaded"))
    })
    .ok()?;

    let mut program = vec![0u16; SHORTCUT_UNITS];
    let mut arguments = vec![0u16; SHORTCUT_UNITS];
    // SAFETY: `IShellLinkW::GetPath` and `GetArguments` with buffers of the lengths passed; the
    // find data output may be null.
    let (found, listed) = unsafe {
        let get_path: unsafe extern "system" fn(
            *mut c_void,
            PWSTR,
            i32,
            *mut c_void,
            u32,
        ) -> HRESULT = link.method(SHELL_LINK_GET_PATH);
        let get_arguments: unsafe extern "system" fn(*mut c_void, PWSTR, i32) -> HRESULT =
            link.method(SHELL_LINK_GET_ARGUMENTS);
        (
            get_path(
                link.0,
                program.as_mut_ptr(),
                SHORTCUT_UNITS as i32,
                ptr::null_mut(),
                SLGP_RAWPATH,
            ),
            get_arguments(link.0, arguments.as_mut_ptr(), SHORTCUT_UNITS as i32),
        )
    };
    check(found).ok()?;
    check(listed).ok()?;
    let program = until_nul(&program);
    (!program.is_empty()).then(|| (program, until_nul(&arguments)))
}

/// Writes a shortcut for the tests.
#[cfg(test)]
pub(crate) fn create_shortcut(path: &Path, program: &Path, arguments: &str) -> Result<(), HRESULT> {
    let link = Interface::create(&CLSID_SHELL_LINK, &IID_SHELL_LINK)?;
    let file = link.query(&IID_PERSIST_FILE)?;
    let (path, program) = (wide(path), wide(program));
    let arguments: Vec<u16> = arguments.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `SetArguments` (11), `SetPath` (20) and `IPersistFile::Save` (6) with
    // NUL-terminated strings.
    unsafe {
        let set: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT = link.method(11);
        check(set(link.0, arguments.as_ptr()))?;
        let set: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT = link.method(20);
        check(set(link.0, program.as_ptr()))?;
        let save: unsafe extern "system" fn(*mut c_void, PCWSTR, i32) -> HRESULT = file.method(6);
        check(save(file.0, path.as_ptr(), 1))
    }
}

/// An owned `BSTR`.
pub(crate) struct Text(pub(crate) BSTR);

impl Text {
    pub(crate) fn new(text: &str) -> Self {
        let units: Vec<u16> = text.encode_utf16().collect();
        // SAFETY: `units` holds the number of units passed.
        Self(unsafe { SysAllocStringLen(units.as_ptr(), units.len() as u32) })
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by `SysAllocStringLen`; null is allowed.
        unsafe { SysFreeString(self.0) };
    }
}

/// One object of a WMI result.
pub(crate) struct WmiObject(Interface);

impl WmiObject {
    /// A string property; `None` when it is absent, empty of value or of another type.
    pub(crate) fn text(&self, name: &str) -> Option<String> {
        let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut value = VARIANT::default();
        // SAFETY: `IWbemClassObject::Get` with a NUL-terminated name and an empty variant;
        // the type and flavor outputs may be null.
        let status = unsafe {
            let get: unsafe extern "system" fn(
                *mut c_void,
                PCWSTR,
                i32,
                *mut VARIANT,
                *mut i32,
                *mut i32,
            ) -> HRESULT = self.0.method(CLASS_OBJECT_GET);
            get(
                self.0.0,
                name.as_ptr(),
                0,
                &mut value,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        check(status).ok()?;
        // SAFETY: `Get` filled the variant; `vt` says which field is set, and the string is
        // read with its own length before the variant is cleared.
        unsafe {
            let inner = &value.Anonymous.Anonymous;
            let text = (inner.vt == VT_BSTR && !inner.Anonymous.bstrVal.is_null()).then(|| {
                let text = inner.Anonymous.bstrVal;
                let units = std::slice::from_raw_parts(text, SysStringLen(text) as usize);
                std::ffi::OsString::from_wide(units)
                    .to_string_lossy()
                    .into_owned()
            });
            VariantClear(&mut value);
            text
        }
    }
}

/// A property to write.
pub(crate) enum Property<'a> {
    Text(&'a str),
    Texts(&'a [&'a str]),
    Flag(bool),
    Number(i32),
}

impl WmiObject {
    /// The raw value of a property; the caller clears it.
    fn variant(&self, name: &str) -> Option<VARIANT> {
        let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut value = VARIANT::default();
        // SAFETY: as in `text`.
        let status = unsafe {
            let get: unsafe extern "system" fn(
                *mut c_void,
                PCWSTR,
                i32,
                *mut VARIANT,
                *mut i32,
                *mut i32,
            ) -> HRESULT = self.0.method(CLASS_OBJECT_GET);
            get(
                self.0.0,
                name.as_ptr(),
                0,
                &mut value,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        check(status).ok()?;
        Some(value)
    }

    pub(crate) fn number(&self, name: &str) -> Option<i32> {
        let mut value = self.variant(name)?;
        // SAFETY: `vt` says which field is set; the variant is cleared once.
        unsafe {
            let inner = &value.Anonymous.Anonymous;
            let number = (inner.vt == VT_I4).then_some(inner.Anonymous.lVal);
            VariantClear(&mut value);
            number
        }
    }

    pub(crate) fn flag(&self, name: &str) -> Option<bool> {
        let mut value = self.variant(name)?;
        // SAFETY: `vt` says which field is set; the variant is cleared once.
        unsafe {
            let inner = &value.Anonymous.Anonymous;
            let flag = (inner.vt == VT_BOOL).then_some(inner.Anonymous.boolVal != 0);
            VariantClear(&mut value);
            flag
        }
    }

    pub(crate) fn set(&self, name: &str, property: Property) -> Result<(), HRESULT> {
        let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut value = VARIANT::default();
        // SAFETY: each branch sets `vt` and the field it names; the strings and the array are
        // owned by the variant, which is cleared after `Put` has copied them.
        unsafe {
            let inner = &mut value.Anonymous.Anonymous;
            match property {
                Property::Text(text) => {
                    let text = Text::new(text);
                    inner.vt = VT_BSTR;
                    inner.Anonymous.bstrVal = text.0;
                    std::mem::forget(text);
                }
                Property::Texts(texts) => {
                    let array = SafeArrayCreateVector(VT_BSTR, 0, texts.len() as u32);
                    if array.is_null() {
                        // E_OUTOFMEMORY
                        return Err(0x8007_000E_u32 as HRESULT);
                    }
                    inner.vt = VT_ARRAY | VT_BSTR;
                    inner.Anonymous.parray = array;
                    for (index, text) in (0i32..).zip(texts) {
                        let text = Text::new(text);
                        let status = SafeArrayPutElement(array, &index, text.0.cast());
                        if status < 0 {
                            VariantClear(&mut value);
                            return Err(status);
                        }
                    }
                }
                Property::Flag(flag) => {
                    inner.vt = VT_BOOL;
                    inner.Anonymous.boolVal = if flag { -1 } else { 0 };
                }
                Property::Number(number) => {
                    inner.vt = VT_I4;
                    inner.Anonymous.lVal = number;
                }
            }
        }
        // SAFETY: `IWbemClassObject::Put` with a NUL-terminated name; a zero type keeps the
        // type the class declares.
        let status = unsafe {
            let put: unsafe extern "system" fn(
                *mut c_void,
                PCWSTR,
                i32,
                *mut VARIANT,
                i32,
            ) -> HRESULT = self.0.method(CLASS_OBJECT_PUT);
            put(self.0.0, name.as_ptr(), 0, &mut value, 0)
        };
        // SAFETY: the variant was filled above and is cleared once.
        unsafe { VariantClear(&mut value) };
        check(status)
    }

    /// A new instance of this class.
    pub(crate) fn instance(&self) -> Result<WmiObject, HRESULT> {
        let mut instance = ptr::null_mut();
        // SAFETY: `IWbemClassObject::SpawnInstance`.
        let status = unsafe {
            let spawn: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT =
                self.0.method(CLASS_OBJECT_SPAWN_INSTANCE);
            spawn(self.0.0, 0, &mut instance)
        };
        Interface::take(status, instance).map(WmiObject)
    }

    /// The empty input parameters of a method of this class.
    pub(crate) fn method_input(&self, method: &str) -> Result<WmiObject, HRESULT> {
        let method: Vec<u16> = method.encode_utf16().chain(std::iter::once(0)).collect();
        let mut class = ptr::null_mut();
        // SAFETY: `IWbemClassObject::GetMethod` asking for the input signature only.
        let status = unsafe {
            let get: unsafe extern "system" fn(
                *mut c_void,
                PCWSTR,
                i32,
                *mut *mut c_void,
                *mut *mut c_void,
            ) -> HRESULT = self.0.method(CLASS_OBJECT_GET_METHOD);
            get(self.0.0, method.as_ptr(), 0, &mut class, ptr::null_mut())
        };
        WmiObject(Interface::take(status, class)?).instance()
    }
}

/// Lets WMI act with the identity of the caller through this proxy.
fn impersonate(proxy: &Interface) -> Result<(), HRESULT> {
    // SAFETY: `proxy` is a live proxy; the null arguments keep the current identity.
    let status = unsafe {
        CoSetProxyBlanket(
            proxy.0,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            ptr::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            ptr::null(),
            EOAC_NONE as u32,
        )
    };
    check(status)
}

/// A connection to one WMI namespace. The caller keeps COM started while it lives.
pub(crate) struct WmiServices(Interface);

fn wmi_failed(status: HRESULT) -> String {
    format!("WMI error {:#010x}", status as u32)
}

impl WmiServices {
    pub(crate) fn connect(namespace: &str) -> Result<Self, HRESULT> {
        let locator = Interface::create(&CLSID_WBEM_LOCATOR, &IID_WBEM_LOCATOR)?;
        let namespace = Text::new(namespace);
        let mut services = ptr::null_mut();
        // SAFETY: `IWbemLocator::ConnectServer` with a namespace and no credentials.
        let status = unsafe {
            let connect: unsafe extern "system" fn(
                *mut c_void,
                BSTR,
                BSTR,
                BSTR,
                BSTR,
                i32,
                BSTR,
                *mut c_void,
                *mut *mut c_void,
            ) -> HRESULT = locator.method(LOCATOR_CONNECT_SERVER);
            connect(
                locator.0,
                namespace.0,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                ptr::null_mut(),
                &mut services,
            )
        };
        let services = Interface::take(status, services)?;
        impersonate(&services)?;
        Ok(Self(services))
    }

    /// The class or instance at `path`.
    pub(crate) fn object(&self, path: &str) -> Result<WmiObject, HRESULT> {
        let path = Text::new(path);
        let mut object = ptr::null_mut();
        // SAFETY: `IWbemServices::GetObject`, synchronous, with no context and no result.
        let status = unsafe {
            let get: unsafe extern "system" fn(
                *mut c_void,
                BSTR,
                i32,
                *mut c_void,
                *mut *mut c_void,
                *mut c_void,
            ) -> HRESULT = self.0.method(SERVICES_GET_OBJECT);
            get(
                self.0.0,
                path.0,
                0,
                ptr::null_mut(),
                &mut object,
                ptr::null_mut(),
            )
        };
        Interface::take(status, object).map(WmiObject)
    }

    /// Writes a new instance.
    pub(crate) fn put_instance(&self, instance: &WmiObject) -> Result<(), HRESULT> {
        // SAFETY: `IWbemServices::PutInstance`, synchronous, creating or updating.
        check(unsafe {
            let put: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                i32,
                *mut c_void,
                *mut c_void,
            ) -> HRESULT = self.0.method(SERVICES_PUT_INSTANCE);
            put(self.0.0, instance.0.0, 0, ptr::null_mut(), ptr::null_mut())
        })
    }

    pub(crate) fn delete_instance(&self, path: &str) -> Result<(), HRESULT> {
        let path = Text::new(path);
        // SAFETY: `IWbemServices::DeleteInstance`, synchronous.
        check(unsafe {
            let delete: unsafe extern "system" fn(
                *mut c_void,
                BSTR,
                i32,
                *mut c_void,
                *mut c_void,
            ) -> HRESULT = self.0.method(SERVICES_DELETE_INSTANCE);
            delete(self.0.0, path.0, 0, ptr::null_mut(), ptr::null_mut())
        })
    }

    /// Calls a method of a class or instance with the parameters in `input`; fails also when
    /// the method returns a value other than zero.
    pub(crate) fn exec_method(
        &self,
        path: &str,
        method: &str,
        input: &WmiObject,
    ) -> Result<(), HRESULT> {
        let (path, method) = (Text::new(path), Text::new(method));
        let mut output = ptr::null_mut();
        // SAFETY: `IWbemServices::ExecMethod`, synchronous.
        let status = unsafe {
            let execute: unsafe extern "system" fn(
                *mut c_void,
                BSTR,
                BSTR,
                i32,
                *mut c_void,
                *mut c_void,
                *mut *mut c_void,
                *mut c_void,
            ) -> HRESULT = self.0.method(SERVICES_EXEC_METHOD);
            execute(
                self.0.0,
                path.0,
                method.0,
                0,
                ptr::null_mut(),
                input.0.0,
                &mut output,
                ptr::null_mut(),
            )
        };
        let output = WmiObject(Interface::take(status, output)?);
        match output.number("ReturnValue") {
            Some(0) => Ok(()),
            // The value is a Windows or WMI error code.
            code => Err(code.unwrap_or(-1)),
        }
    }

    /// Runs a query and hands each object to `each`.
    pub(crate) fn query(
        &self,
        query: &str,
        deadline: Instant,
        mut each: impl FnMut(&WmiObject),
    ) -> Result<(), String> {
        let (language, query) = (Text::new("WQL"), Text::new(query));
        let mut enumerator = ptr::null_mut();
        // SAFETY: `IWbemServices::ExecQuery`, a read-only call.
        let status = unsafe {
            let execute: unsafe extern "system" fn(
                *mut c_void,
                BSTR,
                BSTR,
                i32,
                *mut c_void,
                *mut *mut c_void,
            ) -> HRESULT = self.0.method(SERVICES_EXEC_QUERY);
            execute(
                self.0.0,
                language.0,
                query.0,
                WBEM_FLAGS,
                ptr::null_mut(),
                &mut enumerator,
            )
        };
        let enumerator = Interface::take(status, enumerator).map_err(wmi_failed)?;
        impersonate(&enumerator).map_err(wmi_failed)?;

        loop {
            let left = deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            let timeout = i32::try_from(left).unwrap_or(i32::MAX);
            let mut object = ptr::null_mut();
            let mut returned = 0;
            // SAFETY: `IEnumWbemClassObject::Next` asking for one object into `object`.
            let status = unsafe {
                let next: unsafe extern "system" fn(
                    *mut c_void,
                    i32,
                    u32,
                    *mut *mut c_void,
                    *mut u32,
                ) -> HRESULT = enumerator.method(ENUMERATOR_NEXT);
                next(enumerator.0, timeout, 1, &mut object, &mut returned)
            };
            check(status).map_err(wmi_failed)?;
            if returned > 0 {
                each(&WmiObject(
                    Interface::take(status, object).map_err(wmi_failed)?,
                ));
            }
            match status {
                WBEM_S_FALSE => return Ok(()),
                WBEM_S_TIMEDOUT => return Err("WMI did not answer in time".to_owned()),
                _ if returned == 0 => return Ok(()),
                _ => {}
            }
        }
    }
}

/// Runs a query and hands each object to `each`. The caller keeps COM started.
pub(super) fn wmi_objects(
    namespace: &str,
    query: &str,
    deadline: Instant,
    each: impl FnMut(&WmiObject),
) -> Result<(), String> {
    WmiServices::connect(namespace)
        .map_err(wmi_failed)?
        .query(query, deadline, each)
}
