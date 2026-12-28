//! Starts a program in an AppContainer, from which a program that has been taken over by the data
//! it reads reaches nothing: no capability and so no network, no file of the user, no child
//! process, limited memory, no window and no desktop.
//!
//! The container is of the less privileged kind: what is open to all AppContainers is closed to
//! it. Every file the program opens, its rules and any library beside it, must grant access to
//! [`container_sid`] or to "ALL RESTRICTED APPLICATION PACKAGES", as `C:\Program Files` does.
//! The program itself is opened by this process.
//!
//! Every step of the isolation is part of the creation of the process: when one fails, the
//! program is not started. There is no weaker way to start it.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{FreeSid, PSID, SECURITY_CAPABILITIES};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};

/// The name from which the identifier of the container is derived. No profile is created.
const CONTAINER_NAME: &str = "Tripwarden.Analyzer";

/// Most memory the program may take.
pub const MEMORY_LIMIT: usize = 300 << 20;

/// The exit code of a program that was killed.
const KILLED: u32 = 0xDEAD;

// From `winbase.h`: windows-sys has only the three oldest.
const PACKAGES_OPT_OUT: u32 = 1;
const CHILD_PROCESS_RESTRICTED: u32 = 1;

/// The mitigation policies of the program, two words of flags as `winbase.h` defines them.
///
/// Left out: the prohibition of dynamic code, because YARA-X compiles the rules to machine code
/// while it runs; Control Flow Guard and the shadow stack of the processor, which only protect a
/// program built for them and have not been tried with the code YARA-X generates.
const MITIGATIONS: [u64; 2] = [
    // DEP and SEH overwrite protection.
    0x01 | 0x04
    // Images are relocated even when they do not ask for it.
    | 1 << 8
    // A damaged heap ends the process.
    | 1 << 12
    // Bottom-up and high-entropy address randomisation.
    | 1 << 16 | 1 << 20
    // A wrong use of a handle ends the process.
    | 1 << 24
    // No calls into the window system of the kernel.
    | 1 << 28
    // No DLLs injected through extension points.
    | 1 << 32
    // Only DLLs signed by Microsoft.
    | 1 << 44
    // No fonts of the user.
    | 1 << 48
    // No DLLs from the network or from files of low integrity; system folder first.
    | 1 << 52 | 1 << 56 | 1 << 60,
    // Loaded images cannot be tampered with.
    1 << 12,
];

/// A program running in the sandbox. Dropping it kills it.
pub struct Sandboxed {
    /// The input of the program.
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    process: OwnedHandle,
    /// Closing it kills the program, also when this process ends without doing anything.
    job: OwnedHandle,
}

impl Sandboxed {
    pub fn kill(&self) {
        // SAFETY: the job is open. A failure means that there is nothing left to kill.
        unsafe { TerminateJobObject(self.job.as_raw_handle(), KILLED) };
    }

    /// The exit code, or `None` when the program is still running after `limit`.
    pub fn wait(&self, limit: Duration) -> Option<u32> {
        let limit = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
        let process = self.process.as_raw_handle();
        // SAFETY: the process handle is open.
        if unsafe { WaitForSingleObject(process, limit) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0;
        // SAFETY: the process handle is open and `code` receives one value.
        (unsafe { GetExitCodeProcess(process, &mut code) } != 0).then_some(code)
    }

    /// The most memory the program has held so far, in bytes.
    pub fn peak_memory(&self) -> Option<usize> {
        let limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
            query(&self.job, JobObjectExtendedLimitInformation)?;
        Some(limits.PeakProcessMemoryUsed)
    }
}

impl Drop for Sandboxed {
    fn drop(&mut self) {
        self.kill();
    }
}

fn query<T: Default>(job: &OwnedHandle, class: i32) -> Option<T> {
    let mut value = T::default();
    // SAFETY: each caller passes the class of `T`, and the size is that of `T`.
    let done = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            class,
            (&raw mut value).cast(),
            size_of::<T>() as u32,
            ptr::null_mut(),
        )
    };
    (done != 0).then_some(value)
}

/// The identifier of the container, derived from a name.
struct ContainerSid(PSID);

impl ContainerSid {
    fn new() -> io::Result<Self> {
        let name = wide(OsStr::new(CONTAINER_NAME));
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated and `sid` receives an identifier freed by `drop`.
        let status = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if status < 0 {
            return Err(io::Error::other(format!(
                "cannot derive the container identifier: {status:#010x}"
            )));
        }
        Ok(Self(sid))
    }
}

impl Drop for ContainerSid {
    fn drop(&mut self) {
        // SAFETY: the identifier came from `DeriveAppContainerSidFromAppContainerName`.
        unsafe { FreeSid(self.0) };
    }
}

/// The identifier of the container in text form, `S-1-15-2-...`, to grant it access to files.
pub fn container_sid() -> io::Result<String> {
    let sid = ContainerSid::new()?;
    let mut text = ptr::null_mut();
    // SAFETY: the identifier is valid and `text` receives a string that `LocalFree` releases.
    check(
        unsafe { ConvertSidToStringSidW(sid.0, &mut text) },
        "convert the identifier",
    )?;
    let mut length = 0;
    // SAFETY: the string is NUL-terminated; it is released once, after the copy.
    let result = unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        result
    };
    Ok(result)
}

/// The attributes of a process to be created. The values they point to must outlive it.
struct Attributes<'a> {
    /// Words rather than bytes, for the alignment.
    memory: Vec<usize>,
    values: std::marker::PhantomData<&'a ()>,
}

impl<'a> Attributes<'a> {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: with no list the call only gives the size needed, and reports a failure.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size) };
        let mut memory = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = memory.as_mut_ptr().cast();
        // SAFETY: the list has at least `size` bytes.
        check(
            unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut size) },
            "prepare the process attributes",
        )?;
        Ok(Self {
            memory,
            values: std::marker::PhantomData,
        })
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.memory.as_mut_ptr().cast()
    }

    fn set<T: ?Sized>(&mut self, attribute: u32, value: &'a T, what: &str) -> io::Result<()> {
        let size = size_of_val(value);
        let value: *const c_void = ptr::from_ref(value).cast();
        // SAFETY: the list is initialized, and `value` has `size` bytes and outlives the list.
        let done = unsafe {
            UpdateProcThreadAttribute(
                self.list(),
                0,
                attribute as usize,
                value,
                size,
                ptr::null_mut(),
                ptr::null(),
            )
        };
        check(done, what)
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: the list was initialized by `new`.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// Starts `program`, a full path, in the sandbox. Its error output goes nowhere.
pub fn start(program: &Path, args: &[&OsStr]) -> io::Result<Sandboxed> {
    if !program.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program must be named with its full path",
        ));
    }
    let mut command = Vec::new();
    for argument in std::iter::once(program.as_os_str()).chain(args.iter().copied()) {
        quote(argument, &mut command)?;
    }
    command.push(0);
    let application = wide(program.as_os_str());

    let sid = ContainerSid::new()?;
    let job = job()?;
    // Until the program has been created and this process has closed its ends, another program
    // created without listing its handles would inherit them. Declared before them, so that it
    // is let go after they are closed.
    let _starting = crate::starting_programs();
    let (child_input, input) = pipe()?;
    let (output, child_output) = pipe()?;
    let (errors, child_errors) = pipe()?;
    drop(errors);
    let handles: [HANDLE; 3] = [
        child_input.as_raw_handle(),
        child_output.as_raw_handle(),
        child_errors.as_raw_handle(),
    ];
    for handle in handles {
        // SAFETY: the handle is open.
        check(
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) },
            "pass the pipes on",
        )?;
    }

    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let jobs: [HANDLE; 1] = [job.as_raw_handle()];
    let token = container_token(&capabilities)?;
    let mut attributes = Attributes::new(5)?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
        &PACKAGES_OPT_OUT,
        "leave the group of all packages",
    )?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        &handles,
        "list the handles",
    )?;
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs, "set the job")?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
        &MITIGATIONS,
        "set the mitigation policies",
    )?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
        &CHILD_PROCESS_RESTRICTED,
        "forbid child processes",
    )?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = handles;
    startup.lpAttributeList = attributes.list();

    // Only what Windows itself needs. It starts in the system folder, where it cannot write.
    let folder = system_folder()?;
    let environment = environment(&folder);
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: the strings are NUL-terminated and the environment ends with two NULs; the
    // structures, the attribute list and the values it points to live until the call returns.
    let created = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            application.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS,
            environment.as_ptr().cast(),
            folder.as_ptr(),
            &startup.StartupInfo,
            &mut process,
        )
    };
    check(created, "start the program")?;
    // SAFETY: both handles are new and owned by the caller of `CreateProcessW`.
    let (process, _thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(process.hProcess),
            OwnedHandle::from_raw_handle(process.hThread),
        )
    };
    Ok(Sandboxed {
        stdin: Some(input.into()),
        stdout: Some(output.into()),
        process,
        job,
    })
}

#[link(name = "kernelbase", kind = "raw-dylib")]
unsafe extern "system" {
    /// Documented in `securityappcontainer.h`, and missing from windows-sys.
    fn CreateAppContainerToken(
        token: HANDLE,
        capabilities: *const SECURITY_CAPABILITIES,
        new_token: *mut HANDLE,
    ) -> i32;
}

/// The token of the program: that of this process, put into the container.
///
/// A process cannot be given the container through its attributes without a profile for it, but
/// it can be started with a token made this way.
fn container_token(capabilities: &SECURITY_CAPABILITIES) -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: a null token stands for that of this process; `token` receives a new handle.
    check(
        unsafe { CreateAppContainerToken(ptr::null_mut(), capabilities, &mut token) },
        "set the AppContainer",
    )?;
    // SAFETY: the call succeeded, so the handle is new and owned here.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// A job that allows one process, its memory, and nothing of the desktop.
fn job() -> io::Result<OwnedHandle> {
    // SAFETY: no name and default security; the handle is owned at once.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    check(i32::from(!job.is_null()), "create the job")?;
    // SAFETY: the handle is new and valid.
    let job = unsafe { OwnedHandle::from_raw_handle(job) };

    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = MEMORY_LIMIT;
    limits.JobMemoryLimit = MEMORY_LIMIT;
    set_job(&job, JobObjectExtendedLimitInformation, &limits)?;

    let interface = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    set_job(&job, JobObjectBasicUIRestrictions, &interface)?;
    Ok(job)
}

fn set_job<T>(job: &OwnedHandle, class: i32, value: &T) -> io::Result<()> {
    // SAFETY: each caller passes the class of `T`, and the size is that of `T`.
    let done = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            class,
            ptr::from_ref(value).cast(),
            size_of::<T>() as u32,
        )
    };
    check(done, "limit the job")
}

/// An anonymous pipe, read end first. Neither end is inherited.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: both pointers receive a new handle.
    check(
        unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 0) },
        "create a pipe",
    )?;
    // SAFETY: the call succeeded, so both handles are new and owned here.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

/// The system folder, NUL-terminated.
fn system_folder() -> io::Result<Vec<u16>> {
    let mut buffer = [0u16; 261];
    // SAFETY: the buffer is as long as stated.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), 260) } as usize;
    match buffer.get(..length + 1) {
        Some(folder) if length > 0 => Ok(folder.to_vec()),
        _ => Err(io::Error::other("cannot find the system folder")),
    }
}

/// The environment block: only `SystemRoot`, which Windows libraries expect.
fn environment(system_folder: &[u16]) -> Vec<u16> {
    let folder = system_folder.strip_suffix(&[0]).unwrap_or(system_folder);
    // The folder above the system folder.
    let root = folder
        .iter()
        .rposition(|unit| *unit == u16::from(b'\\'))
        .map_or(folder, |end| &folder[..end]);
    let mut block: Vec<u16> = "SystemRoot=".encode_utf16().collect();
    block.extend_from_slice(root);
    block.extend([0, 0]);
    block
}

/// Appends `argument` to a command line so that the usual parser of Windows programs reads it
/// back as it is.
fn quote(argument: &OsStr, command: &mut Vec<u16>) -> io::Result<()> {
    let units: Vec<u16> = argument.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an argument holds a NUL",
        ));
    }
    let (quotation, backslash) = (u16::from(b'"'), u16::from(b'\\'));
    if !command.is_empty() {
        command.push(u16::from(b' '));
    }
    command.push(quotation);
    let mut backslashes = 0;
    for unit in units {
        if unit == quotation {
            // The backslashes before a quotation mark are doubled, and one escapes the mark.
            command.extend(std::iter::repeat_n(backslash, backslashes + 1));
        }
        backslashes = if unit == backslash {
            backslashes + 1
        } else {
            0
        };
        command.push(unit);
    }
    // Also doubled before the closing mark.
    command.extend(std::iter::repeat_n(backslash, backslashes));
    command.push(quotation);
    Ok(())
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

fn check(result: i32, step: &str) -> io::Result<()> {
    if result != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    Err(io::Error::new(
        error.kind(),
        format!("cannot {step}: {error}"),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::path::PathBuf;

    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetTokenInformation, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES,
        TOKEN_QUERY, TokenIntegrityLevel, TokenIsAppContainer, TokenPrivileges,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessMitigationPolicy, OpenProcessToken, ProcessChildProcessPolicy,
        ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy,
        ProcessImageLoadPolicy, ProcessSignaturePolicy, ProcessStrictHandleCheckPolicy,
        ProcessSystemCallDisablePolicy,
    };

    use super::*;

    /// A folder removed at the end, also when the test fails.
    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            // A program that has just been killed may hold its file for a moment.
            for _ in 0..100 {
                if fs::remove_dir_all(&self.0).is_ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// A probe that waits, with the folder that holds its program.
    fn waiting() -> (Folder, Sandboxed) {
        let test = std::env::current_exe().expect("test program");
        let probe = test
            .ancestors()
            .map(|folder| folder.join("examples/sandbox_probe.exe"))
            .find(|path| path.is_file())
            .expect("the probe is built by `cargo test` without a target filter");
        let folder = std::env::temp_dir().join(format!(
            "tripwarden-sandbox-unit-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&folder).expect("create folder");
        let folder = Folder(folder);
        let program = folder.0.join("sandbox_probe.exe");
        fs::copy(probe, &program).expect("copy the probe");
        let mut child = start(&program, &["wait".as_ref()]).expect("start");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("output"))
            .read_line(&mut line)
            .expect("read");
        assert_eq!(line.trim(), "ready");
        (folder, child)
    }

    /// The information of a token, as words for the alignment.
    fn token_information(token: &OwnedHandle, class: i32) -> Vec<u64> {
        let mut buffer = vec![0u64; 512];
        let mut length = 0;
        // SAFETY: the buffer is as long as stated.
        let done = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                4096,
                &mut length,
            )
        };
        assert_ne!(done, 0, "class {class}: {}", io::Error::last_os_error());
        buffer
    }

    #[test]
    fn the_program_holds_a_low_token_without_privileges() {
        let (_folder, child) = waiting();
        let mut token = ptr::null_mut();
        // SAFETY: the process is open and `token` receives a new handle.
        let done =
            unsafe { OpenProcessToken(child.process.as_raw_handle(), TOKEN_QUERY, &mut token) };
        assert_ne!(done, 0);
        // SAFETY: the handle is new.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let flag = |class| token_information(&token, class)[0] as u32;
        assert_eq!(flag(TokenIsAppContainer), 1);

        let privileges = token_information(&token, TokenPrivileges);
        // SAFETY: the buffer holds a `TOKEN_PRIVILEGES` and is aligned for it.
        let count = unsafe { (*privileges.as_ptr().cast::<TOKEN_PRIVILEGES>()).PrivilegeCount };
        // At most the right to pass through folders and to enlarge the working set.
        assert!(count <= 2, "{count} privileges");

        let label = token_information(&token, TokenIntegrityLevel);
        // SAFETY: the buffer holds a `TOKEN_MANDATORY_LABEL` whose identifier lies inside it,
        // with one sub-authority.
        let level = unsafe {
            let label = &*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
            *GetSidSubAuthority(label.Label.Sid, 0)
        };
        assert!(level <= 0x1000, "integrity {level:#x}");
    }

    #[test]
    fn the_policies_and_the_limits_are_in_force() {
        let (_folder, child) = waiting();
        let policy = |class| {
            let mut flags = 0u64;
            // Each of these policies is one word of flags.
            // SAFETY: the buffer has at least the size passed.
            let done = unsafe {
                GetProcessMitigationPolicy(
                    child.process.as_raw_handle(),
                    class,
                    (&raw mut flags).cast(),
                    size_of::<u32>(),
                )
            };
            assert_ne!(done, 0, "class {class}: {}", io::Error::last_os_error());
            flags as u32
        };
        assert_eq!(policy(ProcessSystemCallDisablePolicy) & 1, 1);
        assert_eq!(policy(ProcessExtensionPointDisablePolicy) & 1, 1);
        assert_eq!(policy(ProcessSignaturePolicy) & 1, 1);
        assert_eq!(policy(ProcessFontDisablePolicy) & 1, 1);
        assert_eq!(policy(ProcessImageLoadPolicy) & 0b111, 0b111);
        assert_eq!(policy(ProcessStrictHandleCheckPolicy) & 1, 1);
        assert_eq!(policy(ProcessChildProcessPolicy) & 1, 1);
        // Left off on purpose: the rules engine compiles code while it runs.
        assert_eq!(policy(ProcessDynamicCodePolicy) & 1, 0);

        let limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
            query(&child.job, JobObjectExtendedLimitInformation).expect("limits");
        let flags = limits.BasicLimitInformation.LimitFlags;
        assert_ne!(flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
        assert_ne!(flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY, 0);
        assert_eq!(limits.BasicLimitInformation.ActiveProcessLimit, 1);
        assert_eq!(limits.ProcessMemoryLimit, MEMORY_LIMIT);
        let interface: JOBOBJECT_BASIC_UI_RESTRICTIONS =
            query(&child.job, JobObjectBasicUIRestrictions).expect("restrictions");
        assert_eq!(interface.UIRestrictionsClass, 0xFF);
    }

    #[test]
    fn it_waits_to_start_while_another_program_is_being_created() {
        let guard = crate::starting_programs();
        let (sender, done) = std::sync::mpsc::channel();
        let starting = std::thread::spawn(move || sender.send(waiting()).ok());
        assert!(done.recv_timeout(Duration::from_millis(500)).is_err());
        drop(guard);
        done.recv_timeout(Duration::from_secs(10)).expect("started");
        starting.join().expect("thread");
    }

    #[test]
    fn arguments_are_quoted_for_the_usual_parser() {
        for (argument, expected) in [
            (r"a b", r#""a b""#),
            (r#"a"b"#, r#""a\"b""#),
            (r"a\b", r#""a\b""#),
            (r"a b\", r#""a b\\""#),
            (r#"a\"b"#, r#""a\\\"b""#),
            ("", r#""""#),
        ] {
            let mut command = Vec::new();
            quote(argument.as_ref(), &mut command).expect("quote");
            assert_eq!(String::from_utf16_lossy(&command), expected, "{argument}");
        }
        assert!(quote("a\0b".as_ref(), &mut Vec::new()).is_err());
    }
}
