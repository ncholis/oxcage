//! Windows AppContainer launch for commands that need no network.
//!
//! The process gets a throw-away AppContainer identity with no capabilities: it
//! cannot reach the network (loopback included) and can only touch the files the
//! identity is granted: the work directory (read/write), `ro_mounts` (read) and
//! the system locations every AppContainer may read. It is created suspended,
//! put in a Job Object that carries the memory and process limits, then resumed.
// shortcut: a program outside the system directories must be listed in ro_mounts, and
// egress through the proxy is impossible (AppContainers cannot reach loopback without
// admin), so runs with allow_net_hosts use the plain Job Object path instead.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{
    DuplicateHandle, HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, REVOKE_ACCESS, SE_FILE_OBJECT,
    SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::runner::{OUTPUT_CAP, StdioMode, win};

const ATTR_SECURITY_CAPABILITIES: usize = 0x0002_0009;
// ACE inherited by sub-containers (directories) and objects (files).
const SUB_CONTAINERS_AND_OBJECTS_INHERIT: u32 = 3;
const ATTR_HANDLE_LIST: usize = 0x0002_0002;
const ERROR_ALREADY_EXISTS_HR: i32 = 0x8007_00B7_u32 as i32;

pub struct Outcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

pub struct Limits {
    pub max_memory_mb: u64,
    pub max_processes: u32,
}

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Windows command-line quoting (the rules `CommandLineToArgvW` undoes).
fn quote(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            c => {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
}

fn win32(code: u32, what: &str) -> Result<()> {
    if code != 0 {
        bail!("{what}: {}", io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

/// An AppContainer identity that exists for one run.
struct Container {
    name: Vec<u16>,
    sid: *mut c_void,
}

impl Container {
    fn create() -> Result<Self> {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            "oxcage.{}.{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let name = wide(name);
        let desc = wide("oxcage sandbox run");
        let mut sid: *mut c_void = null_mut();
        // SAFETY: valid NUL-terminated strings; no capabilities are requested.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                desc.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr == ERROR_ALREADY_EXISTS_HR {
            bail!("AppContainer profile already exists");
        }
        if hr < 0 {
            bail!("CreateAppContainerProfile: {hr:#x}");
        }
        Ok(Self { name, sid })
    }
}

// SAFETY: the SID is immutable after creation and only read through the Win32 API.
unsafe impl Send for Container {}
unsafe impl Sync for Container {}

impl Drop for Container {
    fn drop(&mut self) {
        // SAFETY: the SID came from CreateAppContainerProfile; the name is NUL-terminated.
        unsafe {
            FreeSid(self.sid);
            DeleteAppContainerProfile(self.name.as_ptr());
        }
    }
}

/// Grants (or revokes) the identity access to `path` and everything under it.
fn set_access(path: &Path, sid: *mut c_void, mask: u32, grant: bool) -> Result<()> {
    let name = wide(path);
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: out-pointers are valid; only the DACL is requested.
    win32(
        unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        },
        &format!("reading the ACL of {}", path.display()),
    )?;
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: if grant { GRANT_ACCESS } else { REVOKE_ACCESS },
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    };
    let mut new_dacl: *mut ACL = null_mut();
    // SAFETY: one valid entry; `dacl` is owned by `sd`, which is still alive.
    let merged = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
    let result = if merged == 0 {
        // SAFETY: `name` is NUL-terminated and `new_dacl` is the merged ACL.
        let r = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr().cast_mut(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null(),
            )
        };
        win32(r, &format!("setting the ACL of {}", path.display()))
    } else {
        win32(merged, "building the ACL")
    };
    // SAFETY: both blocks were allocated by the calls above.
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl.cast());
        }
        LocalFree(sd);
    }
    result
}

struct Pipe {
    read: OwnedHandle,
    write: OwnedHandle,
}

fn inheritable() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    }
}

/// A pipe whose child end is inheritable and whose parent end is not.
fn pipe(child_reads: bool) -> io::Result<Pipe> {
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    let sa = inheritable();
    // SAFETY: valid out-pointers and attributes.
    if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles were just created and are owned here.
    let p = unsafe {
        Pipe {
            read: OwnedHandle::from_raw_handle(r),
            write: OwnedHandle::from_raw_handle(w),
        }
    };
    let parent_end = if child_reads { &p.write } else { &p.read };
    // SAFETY: valid handle owned by `p`.
    if unsafe { SetHandleInformation(parent_end.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(p)
}

fn nul() -> io::Result<OwnedHandle> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")?;
    // SAFETY: handle owned by `f`.
    if unsafe { SetHandleInformation(f.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(f.into())
}

/// An inheritable copy of one of our own standard handles, or NUL when there is none.
fn std_copy(which: u32) -> io::Result<OwnedHandle> {
    // SAFETY: plain query.
    let h = unsafe { GetStdHandle(which) };
    if h.is_null() || h as isize == -1 {
        return nul();
    }
    let mut dup: HANDLE = null_mut();
    // SAFETY: duplicating within this process into an inheritable handle.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h,
            GetCurrentProcess(),
            &mut dup,
            0,
            1,
            2,
        )
    };
    if ok == 0 {
        return nul();
    }
    // SAFETY: `dup` is a fresh handle owned here.
    Ok(unsafe { OwnedHandle::from_raw_handle(dup) })
}

fn env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    // The block must be sorted by name, case-insensitively.
    let mut sorted: Vec<_> = env.iter().collect();
    sorted.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block = Vec::new();
    for (k, v) in sorted {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    if env.is_empty() {
        block.push(0);
    }
    block
}

fn read_capped(f: File) -> String {
    let mut buf = Vec::new();
    let mut f = f;
    let _ = (&mut f).take(OUTPUT_CAP).read_to_end(&mut buf);
    let _ = io::copy(&mut f, &mut io::sink());
    String::from_utf8_lossy(&buf).into_owned()
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    limits: Limits,
    program: &str,
    args: &[String],
    work_dir: &Path,
    ro_mounts: &[PathBuf],
    env: &BTreeMap<String, String>,
    mode: StdioMode,
    timeout: Duration,
) -> Result<Outcome> {
    let container = Container::create()?;
    // CreateProcess for an AppContainer fails with ERROR_ENVVAR_NOT_FOUND without LOCALAPPDATA.
    let mut env = env.clone();
    env.entry("LOCALAPPDATA".into())
        .or_insert_with(|| work_dir.join(".tmp").to_string_lossy().into_owned());
    let env = &env;
    set_access(work_dir, container.sid, FILE_ALL_ACCESS, true)?;
    let mut granted = vec![work_dir.to_path_buf()];
    for m in ro_mounts {
        if m.exists() {
            set_access(
                m,
                container.sid,
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                true,
            )?;
            granted.push(m.clone());
        }
    }
    let result = launch(
        &container, limits, program, args, work_dir, env, mode, timeout,
    )
    .await;
    // Identities are per run; drop the stale entries so a reused work_dir stays clean.
    for p in &granted {
        let _ = set_access(p, container.sid, 0, false);
    }
    result
}

struct Started {
    process: OwnedHandle,
    job: win::Job,
    out_r: Option<OwnedHandle>,
    err_r: Option<OwnedHandle>,
}

/// Creates the suspended process, puts it in the job and resumes it. Synchronous so no raw
/// pointer is held across an await.
fn start(
    container: &Container,
    limits: Limits,
    program: &str,
    args: &[String],
    work_dir: &Path,
    env: &BTreeMap<String, String>,
    mode: StdioMode,
) -> Result<Started> {
    // Child-side handles stay alive until after CreateProcessW; parent ends become readers.
    let (stdin_h, stdout_h, stderr_h, out_r, err_r);
    match mode {
        StdioMode::Capture => {
            stdin_h = nul()?;
            let (o, e) = (pipe(false)?, pipe(false)?);
            stdout_h = o.write;
            stderr_h = e.write;
            out_r = Some(o.read);
            err_r = Some(e.read);
        }
        StdioMode::Inherit => {
            stdin_h = std_copy(STD_INPUT_HANDLE)?;
            stdout_h = std_copy(STD_OUTPUT_HANDLE)?;
            stderr_h = std_copy(STD_ERROR_HANDLE)?;
            out_r = None;
            err_r = None;
        }
    }
    let handles: [HANDLE; 3] = [
        stdin_h.as_raw_handle(),
        stdout_h.as_raw_handle(),
        stderr_h.as_raw_handle(),
    ];
    let mut unique: Vec<HANDLE> = Vec::new();
    for h in handles {
        if !unique.contains(&h) {
            unique.push(h);
        }
    }

    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: container.sid,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut size = 0usize;
    // SAFETY: the first call only reports the required size.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) };
    let mut storage = vec![0u64; size.div_ceil(8)];
    let list = storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: `storage` is large and aligned enough for the list.
    if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut size) } == 0 {
        bail!(
            "InitializeProcThreadAttributeList: {}",
            io::Error::last_os_error()
        );
    }
    // SAFETY: `caps` and `unique` outlive CreateProcessW below.
    let set = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            ATTR_SECURITY_CAPABILITIES,
            (&mut caps as *mut SECURITY_CAPABILITIES).cast(),
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            null_mut(),
            null(),
        ) != 0
            && UpdateProcThreadAttribute(
                list,
                0,
                ATTR_HANDLE_LIST,
                unique.as_mut_ptr().cast(),
                unique.len() * std::mem::size_of::<HANDLE>(),
                null_mut(),
                null(),
            ) != 0
    };
    if !set {
        let e = io::Error::last_os_error();
        // SAFETY: initialised above.
        unsafe { DeleteProcThreadAttributeList(list) };
        bail!("UpdateProcThreadAttribute: {e}");
    }

    // SAFETY: all-zero is a valid initial STARTUPINFOEXW.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = handles[0];
    si.StartupInfo.hStdOutput = handles[1];
    si.StartupInfo.hStdError = handles[2];
    si.lpAttributeList = list;

    let mut cmdline = String::new();
    quote(program, &mut cmdline);
    for a in args {
        cmdline.push(' ');
        quote(a, &mut cmdline);
    }
    let mut cmdline = wide(cmdline);
    let env = env_block(env);
    let cwd = wide(work_dir);
    // SAFETY: all-zero is a valid out-structure.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer refers to a live, NUL-terminated or properly sized buffer.
    let created = unsafe {
        CreateProcessW(
            null(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    let create_err = io::Error::last_os_error();
    // SAFETY: initialised above and no longer needed.
    unsafe { DeleteProcThreadAttributeList(list) };
    if created == 0 {
        return Err(create_err).with_context(|| format!("starting {program} in an AppContainer"));
    }
    // SAFETY: both handles were just returned by CreateProcessW.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess),
            OwnedHandle::from_raw_handle(pi.hThread),
        )
    };
    drop((stdin_h, stdout_h, stderr_h));

    // The process is still suspended: on any failure here it must not be left behind.
    let abort = |e: anyhow::Error| {
        // SAFETY: valid process handle owned above.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        e
    };
    let job = win::Job::new(limits.max_memory_mb, limits.max_processes)
        .context("job object for the AppContainer")
        .map_err(abort)?;
    job.assign(process.as_raw_handle())
        .map_err(|e| abort(e.into()))?;
    // SAFETY: valid thread handle from CreateProcessW.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        job.terminate();
        bail!("ResumeThread: {}", io::Error::last_os_error());
    }
    drop(thread);
    Ok(Started {
        process,
        job,
        out_r,
        err_r,
    })
}

#[allow(clippy::too_many_arguments)]
async fn launch(
    container: &Container,
    limits: Limits,
    program: &str,
    args: &[String],
    work_dir: &Path,
    env: &BTreeMap<String, String>,
    mode: StdioMode,
    timeout: Duration,
) -> Result<Outcome> {
    let Started {
        process,
        job,
        out_r,
        err_r,
    } = start(container, limits, program, args, work_dir, env, mode)?;
    let out_task = out_r.map(|h| tokio::task::spawn_blocking(move || read_capped(File::from(h))));
    let err_task = err_r.map(|h| tokio::task::spawn_blocking(move || read_capped(File::from(h))));

    let raw = process.as_raw_handle() as usize;
    let mut wait = tokio::task::spawn_blocking(move || {
        // SAFETY: the handle outlives this task: `process` is dropped only after it is awaited.
        unsafe { WaitForSingleObject(raw as HANDLE, INFINITE) }
    });
    let interrupted = async {
        if mode == StdioMode::Inherit {
            let _ = tokio::signal::ctrl_c().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let mut timed_out = false;
    let mut finished = false;
    tokio::select! {
        _ = &mut wait => finished = true,
        _ = tokio::time::sleep(timeout) => timed_out = true,
        _ = interrupted => {}
    }
    if !finished {
        job.terminate();
        let _ = (&mut wait).await;
    }
    let mut code = 0u32;
    // SAFETY: valid process handle; the process has exited.
    let have_code = unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } != 0;
    job.terminate();
    drop(process);

    let collect = |t: Option<tokio::task::JoinHandle<String>>| async move {
        match t {
            Some(t) => tokio::time::timeout(Duration::from_secs(5), t)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default(),
            None => String::new(),
        }
    };
    Ok(Outcome {
        exit_code: (have_code && !timed_out && finished).then_some(code as i32),
        timed_out,
        stdout: collect(out_task).await,
        stderr: collect(err_task).await,
    })
}
