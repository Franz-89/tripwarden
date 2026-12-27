//! The parts of Windows that are changed through an interface of their own: the service
//! manager, the task scheduler and WMI. Tests put their own in place of these.

use std::ffi::c_void;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use tripwarden_actions::Failure;
use tripwarden_core::ExclusionKind;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError, WAIT_TIMEOUT};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG,
};
use windows_sys::Win32::System::Variant::VARIANT;
use windows_sys::core::{BSTR, GUID, HRESULT};

use super::wmi::Binding;
use super::{hresult, win32};
use crate::autostart::com::{Com, Interface, Property, Text, WmiServices, check};
use crate::autostart::registry::wide;
use crate::autostart::wmi::{Consumer, bounded, consumers};

/// What the actions ask of Windows besides files, processes and the registry.
pub(super) trait Manager {
    /// The start type of a service, `None` when there is none with this name.
    fn service_start(&mut self, name: &str) -> Result<Option<u32>, Failure>;
    fn set_service_start(&mut self, name: &str, start: u32) -> Result<(), Failure>;
    /// Whether the task at `path` is enabled, `None` when there is none.
    fn task_enabled(&mut self, path: &str) -> Result<Option<bool>, Failure>;
    fn set_task_enabled(&mut self, path: &str, enabled: bool) -> Result<(), Failure>;
    fn consumers(&mut self) -> Result<Vec<Consumer>, Failure>;
    fn bindings(&mut self) -> Result<Vec<Binding>, Failure>;
    fn unbind(&mut self, binding: &Binding) -> Result<(), Failure>;
    fn bind(&mut self, binding: &Binding) -> Result<(), Failure>;
    fn add_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure>;
    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure>;
    fn enable_real_time(&mut self) -> Result<(), Failure>;
}

/// The real ones.
pub(super) struct Windows;

const CLSID_TASK_SCHEDULER: GUID = GUID::from_u128(0x0f87369f_a4e5_4cfc_bd3e_73e6154572dd);
const IID_TASK_SERVICE: GUID = GUID::from_u128(0x2faba4c7_4da9_4013_9697_20cc3fd40f85);
// Positions in the method tables; `IUnknown` and `IDispatch` take the first seven.
const SERVICE_GET_FOLDER: usize = 7;
const SERVICE_CONNECT: usize = 10;
const FOLDER_GET_TASK: usize = 13;
const TASK_GET_ENABLED: usize = 10;
const TASK_PUT_ENABLED: usize = 11;

/// The longest a list of bindings may take.
const LIMIT: Duration = Duration::from_secs(8);
const SUBSCRIPTION: &str = r"root\subscription";
const DEFENDER: &str = r"root\Microsoft\Windows\Defender";
const PREFERENCE: &str = "MSFT_MpPreference";

/// Runs a call that may never answer, waiting for it up to `limit`. Whether a change made by a
/// call that did not answer happened is not known: it is told as a time out, never as done.
/// While that call is stuck no other is started on `busy`.
pub(super) fn limited<T: Send + 'static>(
    busy: &'static AtomicBool,
    limit: Duration,
    work: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    bounded(busy, limit, work).unwrap_or(Err(Failure::Other(WAIT_TIMEOUT as i32)))
}

fn last_error() -> Failure {
    // SAFETY: reads the error of the call that just failed on this thread.
    win32(unsafe { GetLastError() })
}

/// A handle of the service manager.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: opened below and closed only here.
        unsafe { CloseServiceHandle(self.0) };
    }
}

impl ScHandle {
    /// The service `name` with the rights `access`, `None` when there is none.
    fn service(name: &str, access: u32) -> Result<Option<Self>, Failure> {
        // SAFETY: the local manager and its active database.
        let manager =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(last_error());
        }
        let manager = Self(manager);
        let name = wide(name);
        // SAFETY: an open manager and a NUL-terminated name.
        let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
        if !service.is_null() {
            return Ok(Some(Self(service)));
        }
        // SAFETY: the error of the call above.
        match unsafe { GetLastError() } {
            ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
            code => Err(win32(code)),
        }
    }
}

/// A scheduled task, and what keeps it usable; the fields are dropped in this order.
struct Task {
    task: Interface,
    _service: Interface,
    _com: Com,
}

fn task(path: &str) -> Result<Option<Task>, Failure> {
    let com = Com::start();
    let failed = |status: HRESULT| hresult(status);
    let service = Interface::create(&CLSID_TASK_SCHEDULER, &IID_TASK_SERVICE).map_err(failed)?;
    let empty = VARIANT::default;
    // SAFETY: `ITaskService::Connect` with four empty variants: this PC, this account.
    let status = unsafe {
        let connect: unsafe extern "system" fn(
            *mut c_void,
            VARIANT,
            VARIANT,
            VARIANT,
            VARIANT,
        ) -> HRESULT = service.method(SERVICE_CONNECT);
        connect(service.0, empty(), empty(), empty(), empty())
    };
    check(status).map_err(failed)?;
    let get = |from: &Interface, index: usize, path: &str| {
        let path = Text::new(path);
        let mut found = std::ptr::null_mut();
        // SAFETY: `ITaskService::GetFolder` and `ITaskFolder::GetTask` take a `BSTR` and give
        // an interface.
        let status = unsafe {
            let get: unsafe extern "system" fn(*mut c_void, BSTR, *mut *mut c_void) -> HRESULT =
                from.method(index);
            get(from.0, path.0, &mut found)
        };
        Interface::take(status, found)
    };
    let root = get(&service, SERVICE_GET_FOLDER, r"\").map_err(failed)?;
    match get(&root, FOLDER_GET_TASK, path) {
        Ok(task) => Ok(Some(Task {
            task,
            _service: service,
            _com: com,
        })),
        Err(status) => match hresult(status) {
            Failure::AlreadyGone => Ok(None),
            failure => Err(failure),
        },
    }
}

/// The changes of WMI, one stuck call at most.
static CHANGES: AtomicBool = AtomicBool::new(false);
/// The longest a call of WMI may take.
const WMI_LIMIT: Duration = Duration::from_secs(30);

/// Runs a call of WMI on a thread of its own.
fn wmi<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    limited(&CHANGES, WMI_LIMIT, move || {
        let _com = Com::start();
        work()
    })
}

/// Calls a method of `MSFT_MpPreference` with one parameter. COM is started by the caller.
fn preference(method: &str, name: &str, value: Property) -> Result<(), Failure> {
    let services = WmiServices::connect(DEFENDER).map_err(hresult)?;
    let input = services
        .object(PREFERENCE)
        .and_then(|class| class.method_input(method))
        .map_err(hresult)?;
    input.set(name, value).map_err(hresult)?;
    services
        .exec_method(PREFERENCE, method, &input)
        .map_err(hresult)
}

fn exclusion(method: &str, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
    let name = match kind {
        ExclusionKind::Path => "ExclusionPath",
        ExclusionKind::Extension => "ExclusionExtension",
        ExclusionKind::Process => "ExclusionProcess",
    };
    let (method, value) = (method.to_owned(), value.to_owned());
    wmi(move || preference(&method, name, Property::Texts(&[&value])))
}

/// The bindings of the subscription namespace. COM is started by the caller.
fn read_bindings() -> Result<Vec<Binding>, Failure> {
    let services = WmiServices::connect(SUBSCRIPTION).map_err(hresult)?;
    let mut found = Vec::new();
    services
        .query(
            "SELECT * FROM __FilterToConsumerBinding",
            Instant::now() + LIMIT,
            |object| {
                let texts = (
                    object.text("__RELPATH"),
                    object.text("Filter"),
                    object.text("Consumer"),
                );
                if let (Some(path), Some(filter), Some(consumer)) = texts {
                    found.push(Binding {
                        path,
                        filter,
                        consumer,
                        delivery_qos: object.number("DeliveryQoS"),
                        deliver_synchronously: object.flag("DeliverSynchronously"),
                        maintain_security_context: object.flag("MaintainSecurityContext"),
                        slow_down_providers: object.flag("SlowDownProviders"),
                    });
                }
            },
        )
        .map_err(|_| Failure::Other(WAIT_TIMEOUT as i32))?;
    Ok(found)
}

/// Writes a binding. COM is started by the caller.
fn make_binding(binding: &Binding) -> Result<(), Failure> {
    let services = WmiServices::connect(SUBSCRIPTION).map_err(hresult)?;
    let instance = services
        .object("__FilterToConsumerBinding")
        .and_then(|class| class.instance())
        .map_err(hresult)?;
    let flags = [
        ("DeliverSynchronously", binding.deliver_synchronously),
        ("MaintainSecurityContext", binding.maintain_security_context),
        ("SlowDownProviders", binding.slow_down_providers),
    ];
    let properties = [
        ("Filter", Some(Property::Text(&binding.filter))),
        ("Consumer", Some(Property::Text(&binding.consumer))),
        ("DeliveryQoS", binding.delivery_qos.map(Property::Number)),
    ]
    .into_iter()
    .chain(flags.map(|(name, flag)| (name, flag.map(Property::Flag))));
    for (name, property) in properties {
        if let Some(property) = property {
            instance.set(name, property).map_err(hresult)?;
        }
    }
    services.put_instance(&instance).map_err(hresult)
}

impl Manager for Windows {
    fn service_start(&mut self, name: &str) -> Result<Option<u32>, Failure> {
        let Some(service) = ScHandle::service(name, SERVICE_QUERY_CONFIG)? else {
            return Ok(None);
        };
        // The largest answer the documentation allows; `u64` elements keep it aligned.
        let mut buffer = vec![0u64; 1024];
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        // SAFETY: `config` points to 8 KiB; the strings it refers to are inside the buffer.
        if unsafe { QueryServiceConfigW(service.0, config, 8 * 1024, &mut needed) } == 0 {
            return Err(last_error());
        }
        // SAFETY: filled by the call above.
        Ok(Some(unsafe { (*config).dwStartType }))
    }

    fn set_service_start(&mut self, name: &str, start: u32) -> Result<(), Failure> {
        let service =
            ScHandle::service(name, SERVICE_CHANGE_CONFIG)?.ok_or(Failure::AlreadyGone)?;
        let null = std::ptr::null();
        // SAFETY: only the start type changes; every other value is kept.
        let done = unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_NO_CHANGE,
                start,
                SERVICE_NO_CHANGE,
                null,
                null,
                std::ptr::null_mut(),
                null,
                null,
                null,
                null,
            )
        };
        if done == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn task_enabled(&mut self, path: &str) -> Result<Option<bool>, Failure> {
        let Some(found) = task(path)? else {
            return Ok(None);
        };
        let mut enabled = 0i16;
        // SAFETY: `IRegisteredTask::get_Enabled` gives a `VARIANT_BOOL`.
        let status = unsafe {
            let get: unsafe extern "system" fn(*mut c_void, *mut i16) -> HRESULT =
                found.task.method(TASK_GET_ENABLED);
            get(found.task.0, &mut enabled)
        };
        check(status).map_err(hresult)?;
        Ok(Some(enabled != 0))
    }

    fn set_task_enabled(&mut self, path: &str, enabled: bool) -> Result<(), Failure> {
        let found = task(path)?.ok_or(Failure::AlreadyGone)?;
        // SAFETY: `IRegisteredTask::put_Enabled` takes a `VARIANT_BOOL`.
        let status = unsafe {
            let put: unsafe extern "system" fn(*mut c_void, i16) -> HRESULT =
                found.task.method(TASK_PUT_ENABLED);
            put(found.task.0, if enabled { -1 } else { 0 })
        };
        check(status).map_err(hresult)
    }

    fn consumers(&mut self) -> Result<Vec<Consumer>, Failure> {
        // The reason is a sentence; the code is that of a time out.
        consumers().map_err(|_| Failure::Other(WAIT_TIMEOUT as i32))
    }

    fn bindings(&mut self) -> Result<Vec<Binding>, Failure> {
        wmi(read_bindings)
    }

    fn unbind(&mut self, binding: &Binding) -> Result<(), Failure> {
        let path = binding.path.clone();
        wmi(move || {
            let services = WmiServices::connect(SUBSCRIPTION).map_err(hresult)?;
            services.delete_instance(&path).map_err(hresult)
        })
    }

    fn bind(&mut self, binding: &Binding) -> Result<(), Failure> {
        let binding = binding.clone();
        wmi(move || make_binding(&binding))
    }

    fn add_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        exclusion("Add", kind, value)
    }

    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        exclusion("Remove", kind, value)
    }

    fn enable_real_time(&mut self) -> Result<(), Failure> {
        wmi(|| preference("Set", "DisableRealtimeMonitoring", Property::Flag(false)))
    }
}
