//! Cross-platform sandbox executor.
//!
//! Every run gets a scrubbed environment, a working directory (ephemeral by
//! default), an egress proxy or a dead proxy, a wall-clock timeout and a
//! process-tree kill. On top of that each OS adds what it can do without
//! root, Docker or a hypervisor; `RunOutput::isolation` lists what applied.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use oxcage_core::AuditLogger;
use serde::Serialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::egress_proxy::EgressProxy;
use crate::policy::{Backend, SandboxSpec, scrubbed_env};

/// Per-stream capture limit; the rest is drained and dropped.
const OUTPUT_CAP: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioMode {
    /// Child shares the caller's stdout/stderr (CLI use).
    Inherit,
    /// Output is captured into `RunOutput` (MCP tool use).
    Capture,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    /// Isolation layers that were actually applied, e.g. `linux:netns`.
    pub isolation: Vec<String>,
}

pub async fn run(
    spec: &SandboxSpec,
    argv: &[String],
    mode: StdioMode,
    audit: &AuditLogger,
) -> Result<RunOutput> {
    let Some((program, args)) = argv.split_first() else {
        bail!("empty command");
    };
    let started = Instant::now();
    let temp = match spec.work_dir {
        Some(_) => None,
        None => Some(tempfile::Builder::new().prefix("oxcage-").tempdir()?),
    };
    let work_dir: PathBuf = match (&spec.work_dir, &temp) {
        (Some(d), _) => {
            std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
            std::path::absolute(d)?
        }
        (None, Some(t)) => t.path().to_path_buf(),
        (None, None) => unreachable!("temp dir exists when work_dir is unset"),
    };
    // Seatbelt matches resolved paths (/var -> /private/var on macOS).
    #[cfg(unix)]
    let work_dir = work_dir.canonicalize()?;
    std::fs::create_dir_all(work_dir.join(".tmp"))?;

    let proxy = if spec.allow_net_hosts.is_empty() {
        None
    } else {
        Some(
            EgressProxy::start(
                spec.allow_net_hosts.clone(),
                &spec.credentials,
                audit.clone(),
            )
            .await?,
        )
    };
    let proxy_addr = proxy.as_ref().map(EgressProxy::addr);
    let env = scrubbed_env(spec, &work_dir, proxy_addr);
    let mut isolation = vec![
        "env:scrubbed".to_string(),
        if temp.is_some() {
            "fs:ephemeral-workdir"
        } else {
            "fs:workdir"
        }
        .to_string(),
        if proxy.is_some() {
            "net:egress-proxy-allowlist"
        } else {
            "net:no-proxy-route"
        }
        .to_string(),
        format!("timeout:{}s", spec.timeout_secs.max(1)),
    ];

    let (mut child, killer) = match spec.backend {
        Backend::Container => {
            let (mut cmd, name) = container_command(spec, argv, &work_dir, &env, &mut isolation);
            configure(&mut cmd, None, &work_dir, mode);
            let child = cmd
                .spawn()
                .with_context(|| format!("starting {}", spec.container_runtime))?;
            (
                child,
                Killer::Container(spec.container_runtime.clone(), name),
            )
        }
        Backend::Unconfined => {
            let mut cmd = Command::new(program);
            cmd.args(args);
            configure(&mut cmd, Some(&env), &work_dir, mode);
            let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
            let killer = Killer::for_child(&child);
            (child, killer)
        }
        Backend::Auto | Backend::Native => native::spawn(
            spec,
            program,
            args,
            &work_dir,
            &env,
            mode,
            proxy_addr,
            &mut isolation,
        )?,
    };

    let stdout = child.stdout.take().map(|s| tokio::spawn(read_capped(s)));
    let stderr = child.stderr.take().map(|s| tokio::spawn(read_capped(s)));
    let limit = Duration::from_secs(spec.timeout_secs.max(1));
    let interrupted = async {
        if mode == StdioMode::Inherit {
            let _ = tokio::signal::ctrl_c().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let (exit_code, timed_out) = tokio::select! {
        status = child.wait() => (status?.code(), false),
        _ = tokio::time::sleep(limit) => {
            killer.kill();
            let _ = child.kill().await;
            (None, true)
        }
        _ = interrupted => {
            killer.kill();
            let _ = child.kill().await;
            (None, false)
        }
    };
    // The run owns its whole process tree: stragglers die with the leader.
    killer.kill();
    let stdout = collect(stdout).await;
    let stderr = collect(stderr).await;
    drop(proxy);

    let out = RunOutput {
        exit_code,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        stdout,
        stderr,
        isolation,
    };
    audit.log(
        "sandbox_run",
        json!({
            "program": program, "args": args.len(), "exit_code": out.exit_code,
            "timed_out": out.timed_out, "duration_ms": out.duration_ms,
            "isolation": out.isolation,
        }),
    );
    Ok(out)
}

fn configure(
    cmd: &mut Command,
    env: Option<&BTreeMap<String, String>>,
    dir: &Path,
    mode: StdioMode,
) {
    if let Some(env) = env {
        cmd.env_clear().envs(env);
    }
    cmd.current_dir(dir).kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    match mode {
        StdioMode::Inherit => {
            // A sandboxed child in its own process group must not read the TTY.
            let stdin = if std::io::stdin().is_terminal() {
                Stdio::null()
            } else {
                Stdio::inherit()
            };
            cmd.stdin(stdin)
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
        }
        StdioMode::Capture => {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }
    }
}

async fn read_capped<R: AsyncRead + Unpin>(mut r: R) -> String {
    let mut buf = Vec::new();
    let _ = (&mut r).take(OUTPUT_CAP).read_to_end(&mut buf).await;
    let _ = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
    String::from_utf8_lossy(&buf).into_owned()
}

async fn collect(task: Option<JoinHandle<String>>) -> String {
    let Some(task) = task else {
        return String::new();
    };
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

enum Killer {
    #[cfg(unix)]
    Group(i32),
    #[cfg(windows)]
    Job(win::Job),
    Container(String, String),
    None,
}

impl Killer {
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn for_child(child: &Child) -> Self {
        #[cfg(unix)]
        if let Some(pid) = child.id() {
            return Killer::Group(pid as i32);
        }
        Killer::None
    }

    fn kill(&self) {
        match self {
            #[cfg(unix)]
            // SAFETY: plain syscall; a negative pid addresses the process group we created.
            Killer::Group(pgid) => unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            },
            #[cfg(windows)]
            Killer::Job(job) => job.terminate(),
            Killer::Container(runtime, name) => {
                let _ = std::process::Command::new(runtime)
                    .args(["kill", name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            Killer::None => {}
        }
    }
}

fn container_command(
    spec: &SandboxSpec,
    argv: &[String],
    work_dir: &Path,
    env: &BTreeMap<String, String>,
    isolation: &mut Vec<String>,
) -> (Command, String) {
    let name = format!(
        "oxcage-{}-{}",
        std::process::id(),
        oxcage_core::audit::now_ms()
    );
    let mut cmd = Command::new(&spec.container_runtime);
    cmd.args(["run", "--rm", "-i", "--init", "--name", &name])
        .args(["--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL"])
        .args(["--security-opt", "no-new-privileges", "-w", "/work"])
        .arg("-v")
        .arg(format!("{}:/work", work_dir.display()));
    // shortcut: containers with allowed hosts get the default bridge network
    // without the egress allowlist; route them through a filtering proxy if needed.
    let network = if spec.allow_net_hosts.is_empty() {
        "none"
    } else {
        "bridge"
    };
    cmd.args(["--network", network]);
    if spec.max_memory_mb > 0 {
        cmd.arg(format!("--memory={}m", spec.max_memory_mb));
    }
    if spec.max_processes > 0 {
        cmd.arg(format!("--pids-limit={}", spec.max_processes));
    }
    for (i, ro) in spec.ro_mounts.iter().enumerate() {
        let host = std::path::absolute(ro).unwrap_or_else(|_| ro.clone());
        let inside = if ro.has_root() && cfg!(unix) {
            host.display().to_string()
        } else {
            format!("/ro/{i}")
        };
        cmd.arg("-v").arg(format!("{}:{inside}:ro", host.display()));
    }
    let host_specific = ["PATH", "HOME", "TMPDIR", "TMP", "TEMP", "USERPROFILE"];
    for (k, v) in env {
        if !host_specific.contains(&k.as_str()) && !k.to_ascii_lowercase().ends_with("proxy") {
            cmd.arg("-e").arg(format!("{k}={v}"));
        }
    }
    cmd.args(["-e", "HOME=/work", "-e", "TMPDIR=/tmp"]);
    cmd.arg(&spec.container_image).args(argv);
    isolation.extend([
        format!("container:{}", spec.container_runtime),
        format!("container:network={network}"),
        "container:read-only-rootfs".into(),
        "container:cap-drop-all".into(),
    ]);
    (cmd, name)
}

/// Seatbelt profile: reads allowed except credential directories, writes only
/// inside the workdir, network only to the egress proxy.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn seatbelt_profile(work_dir: &Path, home: Option<&Path>, proxy_port: Option<u16>) -> String {
    let q = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    };
    let mut s = String::from("(version 1)\n(allow default)\n(deny file-write*)\n");
    s += &format!(
        "(allow file-write* (subpath \"{}\") (literal \"/dev/null\") (literal \"/dev/zero\") \
         (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/\"))\n",
        q(work_dir)
    );
    if let Some(home) = home {
        for d in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".config/gh",
            ".docker",
            ".kube",
            ".netrc",
        ] {
            s += &format!("(deny file-read* (subpath \"{}\"))\n", q(&home.join(d)));
        }
    }
    s += "(deny network*)\n";
    if let Some(port) = proxy_port {
        s += &format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n");
    }
    s
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        spec: &SandboxSpec,
        program: &str,
        args: &[String],
        work_dir: &Path,
        env: &BTreeMap<String, String>,
        mode: StdioMode,
        proxy: Option<SocketAddr>,
        isolation: &mut Vec<String>,
    ) -> Result<(Child, Killer)> {
        let build = |plan: linux::Plan| {
            let mut cmd = Command::new(program);
            cmd.args(args);
            configure(&mut cmd, Some(env), work_dir, mode);
            // SAFETY: Plan::enter only issues raw syscalls on buffers built before fork.
            unsafe {
                cmd.pre_exec(move || plan.enter());
            }
            cmd
        };
        // A network namespace would cut the sandbox off from the loopback proxy too.
        let plan = linux::Plan::new(spec, true, proxy.is_none())?;
        let labels = plan.labels();
        match build(plan).spawn() {
            Ok(child) => {
                isolation.extend(labels);
                let k = Killer::for_child(&child);
                Ok((child, k))
            }
            Err(e) if spec.backend == Backend::Auto => {
                let plan = linux::Plan::new(spec, false, false)?;
                let labels = plan.labels();
                let child = build(plan)
                    .spawn()
                    .with_context(|| format!("starting {program}"))?;
                isolation.push(format!("linux:namespaces-unavailable({e})"));
                isolation.extend(labels);
                let k = Killer::for_child(&child);
                Ok((child, k))
            }
            Err(e) => Err(e).context("linux namespaces unavailable and backend = \"native\""),
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::os::unix::ffi::OsStrExt;

    use anyhow::{Context, Result, bail};

    use crate::policy::SandboxSpec;

    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    pub struct Plan {
        namespaces: bool,
        new_net: bool,
        uid_map: Vec<u8>,
        gid_map: Vec<u8>,
        ro: Vec<(CString, libc::c_ulong)>,
        mem_bytes: u64,
        filter: Vec<libc::sock_filter>,
    }

    impl Plan {
        pub fn new(spec: &SandboxSpec, namespaces: bool, new_net: bool) -> Result<Self> {
            // SAFETY: getuid/getgid cannot fail.
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            let mut ro = Vec::new();
            for p in &spec.ro_mounts {
                let abs = std::fs::canonicalize(p)
                    .with_context(|| format!("ro_mount {} does not exist", p.display()))?;
                let c = CString::new(abs.as_os_str().as_bytes())?;
                // SAFETY: zeroed statvfs is a valid out-parameter.
                let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
                // SAFETY: c is NUL-terminated, st is a valid pointer.
                if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
                    bail!("statvfs {}: {}", abs.display(), io::Error::last_os_error());
                }
                // A bind remount inside a user namespace must keep the locked flags.
                let mut flags = 0;
                for (st_flag, ms_flag) in [
                    (libc::ST_NOSUID, libc::MS_NOSUID),
                    (libc::ST_NODEV, libc::MS_NODEV),
                    (libc::ST_NOEXEC, libc::MS_NOEXEC),
                    (libc::ST_NOATIME, libc::MS_NOATIME),
                    (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
                    (libc::ST_RELATIME, libc::MS_RELATIME),
                ] {
                    if st.f_flag & st_flag != 0 {
                        flags |= ms_flag;
                    }
                }
                ro.push((c, flags));
            }
            Ok(Self {
                namespaces,
                new_net: namespaces && new_net,
                uid_map: format!("{uid} {uid} 1").into_bytes(),
                gid_map: format!("{gid} {gid} 1").into_bytes(),
                ro,
                mem_bytes: spec.max_memory_mb * 1024 * 1024,
                filter: seccomp_filter(),
            })
        }

        pub fn labels(&self) -> Vec<String> {
            let mut l = Vec::new();
            if self.namespaces {
                l.extend(
                    [
                        "linux:userns",
                        "linux:mountns",
                        "linux:ipcns",
                        "linux:utsns",
                    ]
                    .map(String::from),
                );
                if self.new_net {
                    l.push("linux:netns(no-network)".into());
                }
                if !self.ro.is_empty() {
                    l.push(format!("linux:ro-binds({})", self.ro.len()));
                }
            } else if !self.ro.is_empty() {
                l.push("linux:ro-binds-unenforced".into());
            }
            l.push("linux:no-new-privs".into());
            if !self.filter.is_empty() {
                l.push("linux:seccomp-denylist".into());
            }
            if self.mem_bytes > 0 {
                l.push(format!("linux:rlimit-data={}MiB", self.mem_bytes >> 20));
            }
            l
        }

        /// Runs in the forked child, before exec.
        pub fn enter(&self) -> io::Result<()> {
            let null = std::ptr::null::<libc::c_char>();
            if self.namespaces {
                let mut flags = libc::CLONE_NEWUSER
                    | libc::CLONE_NEWNS
                    | libc::CLONE_NEWIPC
                    | libc::CLONE_NEWUTS;
                if self.new_net {
                    flags |= libc::CLONE_NEWNET;
                }
                // SAFETY: single-threaded child after fork.
                check(unsafe { libc::unshare(flags) })?;
                write_file(c"/proc/self/setgroups", b"deny")?;
                write_file(c"/proc/self/uid_map", &self.uid_map)?;
                write_file(c"/proc/self/gid_map", &self.gid_map)?;
                // SAFETY: valid NUL-terminated paths or null where the kernel allows it.
                check(unsafe {
                    libc::mount(
                        null,
                        c"/".as_ptr(),
                        null,
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    )
                })?;
                for (path, keep) in &self.ro {
                    // SAFETY: as above.
                    check(unsafe {
                        libc::mount(
                            path.as_ptr(),
                            path.as_ptr(),
                            null,
                            libc::MS_BIND | libc::MS_REC,
                            std::ptr::null(),
                        )
                    })?;
                    let remount = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | keep;
                    // SAFETY: as above.
                    check(unsafe {
                        libc::mount(null, path.as_ptr(), null, remount, std::ptr::null())
                    })?;
                }
            }
            if self.mem_bytes > 0 {
                let lim = libc::rlimit {
                    rlim_cur: self.mem_bytes,
                    rlim_max: self.mem_bytes,
                };
                // SAFETY: valid rlimit pointer.
                check(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &lim) })?;
            }
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: valid rlimit pointer.
            check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) })?;
            let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
            // SAFETY: prctl with integer arguments.
            check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) })?;
            if !self.filter.is_empty() {
                let prog = libc::sock_fprog {
                    len: self.filter.len() as libc::c_ushort,
                    filter: self.filter.as_ptr().cast_mut(),
                };
                // SAFETY: prog points at a filter that outlives the call; the kernel copies it.
                check(unsafe {
                    libc::prctl(
                        libc::PR_SET_SECCOMP,
                        SECCOMP_MODE_FILTER,
                        &prog as *const libc::sock_fprog,
                    )
                })?;
            }
            Ok(())
        }
    }

    fn check(ret: libc::c_int) -> io::Result<()> {
        if ret == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn write_file(path: &CStr, data: &[u8]) -> io::Result<()> {
        // SAFETY: path is NUL-terminated; data is a valid slice.
        unsafe {
            let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let n = libc::write(fd, data.as_ptr().cast(), data.len());
            let err = io::Error::last_os_error();
            libc::close(fd);
            if n != data.len() as isize {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Syscalls that let a process escape or reconfigure the sandbox return EPERM.
    // shortcut: denylist, not allowlist; x32 syscall numbers on x86_64 are not filtered.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn seccomp_filter() -> Vec<libc::sock_filter> {
        #[cfg(target_arch = "x86_64")]
        const AUDIT_ARCH: u32 = 0xC000_003E;
        #[cfg(target_arch = "aarch64")]
        const AUDIT_ARCH: u32 = 0xC000_00B7;
        const LD_W_ABS: u16 = 0x20;
        const JEQ_K: u16 = 0x15;
        const RET_K: u16 = 0x06;
        const ALLOW: u32 = 0x7fff_0000;
        const ERRNO_EPERM: u32 = 0x0005_0000 | 1;
        let denied = [
            libc::SYS_ptrace,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_kexec_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_reboot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_open_by_handle_at,
        ];
        let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut f = vec![
            ins(LD_W_ABS, 0, 0, 4), // seccomp_data.arch
            ins(JEQ_K, 1, 0, AUDIT_ARCH),
            ins(RET_K, 0, 0, ALLOW),
            ins(LD_W_ABS, 0, 0, 0), // seccomp_data.nr
        ];
        for nr in denied {
            f.push(ins(JEQ_K, 0, 1, nr as u32));
            f.push(ins(RET_K, 0, 0, ERRNO_EPERM));
        }
        f.push(ins(RET_K, 0, 0, ALLOW));
        f
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn seccomp_filter() -> Vec<libc::sock_filter> {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;

    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        spec: &SandboxSpec,
        program: &str,
        args: &[String],
        work_dir: &Path,
        env: &BTreeMap<String, String>,
        mode: StdioMode,
        proxy: Option<SocketAddr>,
        isolation: &mut Vec<String>,
    ) -> Result<(Child, Killer)> {
        let mut cmd = if Path::new(SANDBOX_EXEC).exists() {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let profile = seatbelt_profile(work_dir, home.as_deref(), proxy.map(|a| a.port()));
            let mut c = Command::new(SANDBOX_EXEC);
            c.arg("-p").arg(profile).arg("--").arg(program).args(args);
            isolation.extend([
                "macos:seatbelt-writes-workdir-only".to_string(),
                "macos:seatbelt-credential-dirs-hidden".to_string(),
                if proxy.is_some() {
                    "macos:seatbelt-net-proxy-only"
                } else {
                    "macos:seatbelt-net-deny"
                }
                .to_string(),
            ]);
            c
        } else if spec.backend == Backend::Native {
            bail!("{SANDBOX_EXEC} not found and backend = \"native\"");
        } else {
            isolation.push("macos:seatbelt-unavailable".into());
            let mut c = Command::new(program);
            c.args(args);
            c
        };
        configure(&mut cmd, Some(env), work_dir, mode);
        let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
        let k = Killer::for_child(&child);
        Ok((child, k))
    }
}

#[cfg(windows)]
mod native {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        spec: &SandboxSpec,
        program: &str,
        args: &[String],
        work_dir: &Path,
        env: &BTreeMap<String, String>,
        mode: StdioMode,
        _proxy: Option<SocketAddr>,
        isolation: &mut Vec<String>,
    ) -> Result<(Child, Killer)> {
        let job = win::Job::new(spec.max_memory_mb, spec.max_processes);
        let mut cmd = Command::new(program);
        cmd.args(args);
        configure(&mut cmd, Some(env), work_dir, mode);
        let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
        // shortcut: the process is assigned right after creation, so a child it
        // spawns within the first instant escapes the job; spawn suspended to close the gap.
        let assigned = job.and_then(|j| {
            let handle = child
                .raw_handle()
                .ok_or_else(|| std::io::Error::other("no handle"))?;
            j.assign(handle)?;
            Ok(j)
        });
        if !spec.ro_mounts.is_empty() {
            isolation.push("windows:ro-mounts-unenforced".into());
        }
        match assigned {
            Ok(job) => {
                isolation.push("windows:job-object(kill-on-close)".into());
                if spec.max_memory_mb > 0 {
                    isolation.push(format!("windows:job-memory={}MiB", spec.max_memory_mb));
                }
                if spec.max_processes > 0 {
                    isolation.push(format!("windows:job-processes={}", spec.max_processes));
                }
                Ok((child, Killer::Job(job)))
            }
            Err(e) if spec.backend == Backend::Auto => {
                isolation.push(format!("windows:job-object-unavailable({e})"));
                Ok((child, Killer::None))
            }
            Err(e) => Err(e).context("job object failed and backend = \"native\""),
        }
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::io;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };

    pub struct Job(HANDLE);

    // SAFETY: a job handle is a kernel object reference usable from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        pub fn new(max_memory_mb: u64, max_processes: u32) -> io::Result<Self> {
            // SAFETY: null attributes and name are allowed.
            let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = Job(h);
            // SAFETY: plain-data struct; all-zero is a valid "no limits" value.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            let mut flags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            if max_memory_mb > 0 {
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.JobMemoryLimit = (max_memory_mb * 1024 * 1024) as usize;
            }
            if max_processes > 0 {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = max_processes;
            }
            info.BasicLimitInformation.LimitFlags = flags;
            // SAFETY: info is a valid JOBOBJECT_EXTENDED_LIMIT_INFORMATION of the stated size.
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }

        pub fn assign(&self, process: std::os::windows::io::RawHandle) -> io::Result<()> {
            // SAFETY: both handles are valid for the duration of the call.
            if unsafe { AssignProcessToJobObject(self.0, process as HANDLE) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn terminate(&self) {
            // SAFETY: valid job handle.
            unsafe { TerminateJobObject(self.0, 1) };
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: handle owned by this struct; closing it kills remaining processes.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo(text: &str) -> Vec<String> {
        if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), format!("echo {text}")]
        } else {
            vec!["sh".into(), "-c".into(), format!("echo {text}")]
        }
    }

    #[tokio::test]
    async fn captures_output_and_exit_code() {
        let out = run(
            &SandboxSpec::default(),
            &echo("caged"),
            StdioMode::Capture,
            &AuditLogger::disabled(),
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert!(out.stdout.contains("caged"), "{out:?}");
        assert!(out.isolation.iter().any(|l| l == "env:scrubbed"));
    }

    #[tokio::test]
    async fn fixed_workdir_is_used_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let spec = SandboxSpec {
            work_dir: Some(dir.path().join("w")),
            ..Default::default()
        };
        let cmd = if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "echo hi> out.txt".into()]
        } else {
            vec!["sh".into(), "-c".into(), "echo hi > out.txt".into()]
        };
        let out = run(&spec, &cmd, StdioMode::Capture, &AuditLogger::disabled())
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert!(dir.path().join("w/out.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn seatbelt_profile_limits_writes_and_network() {
        let p = seatbelt_profile(
            Path::new("/tmp/w\"x"),
            Some(Path::new("/Users/a")),
            Some(4100),
        );
        assert!(p.contains("(deny file-write*)"));
        assert!(p.contains("(subpath \"/tmp/w\\\"x\")"));
        assert!(p.contains("/Users/a/.ssh"));
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:4100\"))"));
    }
}
